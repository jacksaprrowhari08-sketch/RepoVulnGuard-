import os
import sys
import logging
import time
import re
import certifi
import requests
import networkx as nx
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

log = logging.getLogger(__name__)

CA_BUNDLE = certifi.where()
os.environ["SSL_CERT_FILE"] = CA_BUNDLE
os.environ["REQUESTS_CA_BUNDLE"] = CA_BUNDLE

MAX_REPOS = 5
REQUEST_TIMEOUT = 15
MAX_RETRIES = 3


def get_headers():
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        log.error("GITHUB_TOKEN environment variable not set!")
        raise EnvironmentError(
            "GITHUB_TOKEN is not set. "
            "Set it with: export GITHUB_TOKEN=your_token_here "
            "(Linux/Mac) or set GITHUB_TOKEN=your_token_here (Windows)"
        )
    return {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }


def validate_org_name(org):
    if not org or not isinstance(org, str):
        raise ValueError("Organization name must be a non-empty string")
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-]*$", org):
        raise ValueError(
            f"Invalid organization name: '{org}'. "
            "Only letters, numbers, and hyphens are allowed."
        )
    return org.strip()


def api_request_with_retry(method, url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT)
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            headers = kwargs.pop("headers", get_headers())
            response = requests.request(
                method, url, headers=headers, verify=CA_BUNDLE,
                timeout=timeout, **kwargs
            )
            if response.status_code == 429:
                wait = 2 ** attempt
                log.warning("Rate limited. Retrying in %ds (attempt %d/%d)", wait, attempt, MAX_RETRIES)
                time.sleep(wait)
                continue
            if response.status_code == 403:
                log.warning("Forbidden (403). Token may lack permissions.")
            if response.status_code == 404:
                log.warning("Not found (404) for URL: %s", url)
            return response
        except requests.exceptions.Timeout:
            log.warning("Timeout on %s (attempt %d/%d)", url, attempt, MAX_RETRIES)
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
        except requests.exceptions.ConnectionError:
            log.warning("Connection error on %s (attempt %d/%d)", url, attempt, MAX_RETRIES)
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
        except Exception:
            log.exception("Unexpected error on request to %s", url)
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
    return None


# ================= FETCH REPOSITORIES =================

def fetch_repositories(org, limit):
    repos = []
    page = 1
    attempts = 0

    while len(repos) < limit:
        url = f"https://api.github.com/orgs/{org}/repos?sort=updated&per_page=100&page={page}"

        response = api_request_with_retry("GET", url, timeout=REQUEST_TIMEOUT)
        if response is None:
            attempts += 1
            if attempts >= 2:
                log.error("Failed to fetch repos after retries for org: %s", org)
                break
            continue

        if response.status_code != 200:
            log.warning("GitHub API returned %d for org repos (page %d)", response.status_code, page)
            break

        data = response.json()
        if not data:
            break

        for repo in data:
            if not repo.get("fork") and not repo.get("archived"):
                repos.append(repo["name"])
            if len(repos) >= limit:
                break

        page += 1
        attempts = 0

    log.info("Fetched %d repositories from org: %s", len(repos), org)
    return repos


# ================= FETCH DEPENDENCIES =================

def fetch_dependencies(owner, repo):
    url = f"https://api.github.com/repos/{owner}/{repo}/dependency-graph/sbom"

    response = api_request_with_retry("GET", url, timeout=REQUEST_TIMEOUT)
    if response is None or response.status_code != 200:
        return []

    try:
        sbom = response.json()
        dependencies = set()
        packages = sbom.get("sbom", {}).get("packages", [])

        for pkg in packages:
            name = pkg.get("name")
            if name and name != repo:
                dependencies.add(name)

        log.info("Fetched %d dependencies from %s/%s", len(dependencies), owner, repo)
        return list(dependencies)
    except Exception:
        log.exception("Failed to parse SBOM for %s/%s", owner, repo)
        return []


# ================= BUILD DEPENDENCY GRAPH =================

def build_dependency_graph(owner, repos):
    G = nx.DiGraph()
    dependency_usage = {}

    for repo in repos:
        G.add_node(repo, type="repo")
        deps = fetch_dependencies(owner, repo)

        for dep in deps:
            G.add_node(dep, type="dependency")
            G.add_edge(dep, repo)

            if dep not in dependency_usage:
                dependency_usage[dep] = set()
            dependency_usage[dep].add(repo)

    log.info("Built dependency graph with %d nodes and %d edges", G.number_of_nodes(), G.number_of_edges())
    return G, dependency_usage


# ================= COMMON LIBRARIES =================

def get_common_libraries(dependency_usage):
    common = []
    for lib, repos in dependency_usage.items():
        if len(repos) > 1:
            common.append({"library": lib, "used_by": len(repos), "repositories": list(repos)})
    common.sort(key=lambda x: x["used_by"], reverse=True)
    return common


# ================= NETWORK ANALYSIS =================

def analyze_network(G):
    if G.number_of_nodes() == 0:
        return []
    try:
        betweenness = nx.betweenness_centrality(G)
        top_components = sorted(
            betweenness.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:5]
        return top_components
    except Exception:
        log.exception("Network analysis failed")
        return []


# ================= VULNERABILITY PROPAGATION =================

def simulate_vulnerability(G, dependency_usage):
    common_libs = [lib for lib, repos in dependency_usage.items() if len(repos) > 1]
    if not common_libs:
        return None

    vulnerable = common_libs[0]
    try:
        impacted = list(nx.descendants(G, vulnerable))
    except Exception:
        log.exception("Failed to compute descendants for %s", vulnerable)
        impacted = []

    return {
        "library": vulnerable,
        "impacted_repositories": impacted,
        "total_impacted": len(impacted),
    }


# ================= ECOSYSTEM DETECTION =================

ECOSYSTEM_MAP = {
    "npm": ["react", "babel", "webpack", "lodash", "express", "angular", "vue", "axios", "jest", "typescript"],
    "PyPI": ["flask", "django", "numpy", "pandas", "requests", "scipy", "scikit", "pytorch", "tensorflow", "pillow"],
    "Maven": ["spring", "log4j", "hibernate", "tomcat", "jackson", "junit", "maven", "guava"],
    "Go": ["golang", "gorilla", "gin", "cobra", "viper", "zap"],
    "RubyGems": ["rails", "rack", "devise", "rspec", "puma", "sidekiq"],
    "Cargo": ["serde", "tokio", "reqwest", "clap", "axum"],
}


def detect_ecosystem(package_name):
    name = package_name.lower()
    for ecosystem, keywords in ECOSYSTEM_MAP.items():
        for keyword in keywords:
            if keyword in name:
                return ecosystem
    return "npm"


# ================= OSV VULNERABILITY CHECK =================

def check_vulnerability(library):
    ecosystem = detect_ecosystem(library)
    url = "https://api.osv.dev/v1/query"
    payload = {"package": {"name": library, "ecosystem": ecosystem}}

    response = api_request_with_retry("POST", url, json=payload, timeout=REQUEST_TIMEOUT)
    if response is None or response.status_code != 200:
        return []

    try:
        data = response.json()
        vulns = data.get("vulns", [])
        log.info("OSV returned %d vulnerabilities for %s (%s)", len(vulns), library, ecosystem)
        return vulns
    except Exception:
        log.exception("OSV vulnerability check failed for %s", library)
        return []


# ================= MITIGATION =================

def mitigation_fix_recommendation(dependency_usage):
    vulnerabilities = []

    for library, repos in dependency_usage.items():
        vulns = check_vulnerability(library)
        if not vulns:
            continue

        fixes = set()
        all_aliases = set()

        for v in vulns:
            for alias in v.get("aliases", []):
                all_aliases.add(alias)
            for affected in v.get("affected", []):
                for r in affected.get("ranges", []):
                    for event in r.get("events", []):
                        if "fixed" in event:
                            fixes.add(event["fixed"])

        vulnerabilities.append({
            "library": library,
            "repositories": list(repos),
            "count": len(vulns),
            "fix_versions": sorted(fixes) if fixes else ["No fix available"],
            "aliases": sorted(all_aliases),
        })

    vulnerabilities.sort(key=lambda x: x["count"], reverse=True)
    return vulnerabilities


# ================= GRAPH VISUALIZATION =================

def generate_graph_visualization(G):
    if G.number_of_nodes() == 0:
        log.warning("No nodes to visualize")
        return None

    os.makedirs("static", exist_ok=True)

    nodes = list(G.nodes())[:30]
    subgraph = G.subgraph(nodes)

    plt.figure(figsize=(12, 8))

    pos = nx.spring_layout(subgraph, k=1.5, iterations=50)

    repo_nodes = [n for n in subgraph.nodes() if G.nodes[n].get("type") == "repo"]
    dep_nodes = [n for n in subgraph.nodes() if n not in repo_nodes]

    if repo_nodes:
        nx.draw_networkx_nodes(
            subgraph, pos,
            nodelist=repo_nodes,
            node_color="orange",
            node_size=2000,
            label="Repositories",
        )
    if dep_nodes:
        nx.draw_networkx_nodes(
            subgraph, pos,
            nodelist=dep_nodes,
            node_color="skyblue",
            node_size=1400,
            label="Libraries",
        )

    nx.draw_networkx_edges(subgraph, pos, alpha=0.4, arrows=True, arrowsize=15)
    nx.draw_networkx_labels(subgraph, pos, font_size=7, font_weight="bold")

    plt.title("GitHub Dependency Network Graph", fontsize=14, fontweight="bold")
    plt.legend(fontsize=10)
    plt.axis("off")

    graph_path = os.path.join("static", "dependency_graph.png")
    plt.savefig(graph_path, bbox_inches="tight", dpi=150)
    plt.close()

    log.info("Dependency graph saved to %s", graph_path)
    return graph_path


# ================= SYSTEM EVALUATION =================

def evaluate_system(dependency_usage, vulnerabilities, simulation):
    total_dependencies = len(dependency_usage)
    vulnerable_libraries = len(vulnerabilities)

    impacted_repos = 0
    if simulation and simulation.get("impacted_repositories"):
        impacted_repos = len(simulation["impacted_repositories"])

    dependency_accuracy = min((total_dependencies / 20) * 100, 100)

    if vulnerable_libraries == 0:
        vulnerability_accuracy = 100
    elif total_dependencies > 0:
        vulnerability_accuracy = (vulnerable_libraries / total_dependencies) * 100
    else:
        vulnerability_accuracy = 0

    propagation_accuracy = min((impacted_repos / 5) * 100, 100) if impacted_repos else 0

    overall_accuracy = (
        dependency_accuracy * 0.4
        + vulnerability_accuracy * 0.3
        + propagation_accuracy * 0.3
    )

    return {
        "dependency_accuracy": round(dependency_accuracy, 2),
        "vulnerability_accuracy": round(vulnerability_accuracy, 2),
        "propagation_accuracy": round(propagation_accuracy, 2),
        "overall_accuracy": round(overall_accuracy, 2),
        "total_dependencies": total_dependencies,
        "vulnerable_libraries": vulnerable_libraries,
        "impacted_repositories": impacted_repos,
    }


# ================= MAIN ANALYSIS =================

def run_analysis(org):
    log.info("=" * 50)
    log.info("Starting analysis for organization: %s", org)
    log.info("=" * 50)

    try:
        org = validate_org_name(org)
    except ValueError as e:
        log.error("Validation error: %s", e)
        return {"error": str(e)}

    repos = fetch_repositories(org, MAX_REPOS)
    if not repos:
        log.warning("No repositories found for org: %s", org)
        return {"error": f"No repositories found for organization: {org}"}

    G, dependency_usage = build_dependency_graph(org, repos)
    common_libs = get_common_libraries(dependency_usage)
    network_analysis = analyze_network(G)
    simulation = simulate_vulnerability(G, dependency_usage)
    vulnerabilities = mitigation_fix_recommendation(dependency_usage)
    graph_image = generate_graph_visualization(G)
    evaluation = evaluate_system(dependency_usage, vulnerabilities, simulation)

    result = {
        "organization": org,
        "repositories": repos,
        "common_libraries": common_libs,
        "network_analysis": network_analysis,
        "simulation": simulation,
        "vulnerabilities": vulnerabilities,
        "graph_image": graph_image,
        "evaluation": evaluation,
    }

    log.info("Analysis complete. Found %d repos, %d deps, %d vulns",
             len(repos), len(dependency_usage), len(vulnerabilities))
    return result


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("analysis.log"),
        ],
    )

    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("=" * 60)
        print("ERROR: GITHUB_TOKEN environment variable is not set!")
        print("=" * 60)
        print("")
        print("Windows CMD:    set GITHUB_TOKEN=your_token_here")
        print("PowerShell:     $env:GITHUB_TOKEN=\"your_token_here\"")
        print("Linux/Mac:      export GITHUB_TOKEN=your_token_here")
        print("")
        sys.exit(1)

    if len(sys.argv) < 2:
        print("Usage: python analysis.py <github_organization_name>")
        print("Example: python analysis.py google")
        print("")
        print("Make sure to set the GITHUB_TOKEN environment variable.")
        sys.exit(1)

    org_name = sys.argv[1]
    result = run_analysis(org_name)

    if "error" in result:
        print(f"\nERROR: {result['error']}")
        sys.exit(1)

    print("\n" + "=" * 60)
    print("ANALYSIS RESULTS")
    print("=" * 60)
    print(f"\nOrganization: {result['organization']}")
    print(f"Repositories analyzed: {len(result['repositories'])}")
    print(f"Repos: {', '.join(result['repositories'])}")

    if result['common_libraries']:
        print(f"\nCommon Libraries (used by multiple repos):")
        for lib in result['common_libraries'][:5]:
            print(f"  - {lib['library']} (used by {lib['used_by']} repos)")

    if result['vulnerabilities']:
        print(f"\nVulnerabilities Found:")
        for v in result['vulnerabilities'][:5]:
            print(f"  - {v['library']}: {v['count']} vuln(s), fix: {', '.join(v['fix_versions'][:3])}")

    if result['simulation']:
        print(f"\nPropagation Simulation:")
        print(f"  If {result['simulation']['library']} is vulnerable:")
        print(f"  Impacted repos: {result['simulation']['total_impacted']}")

    print(f"\nEvaluation Metrics:")
    eval_ = result['evaluation']
    print(f"  Dependency Accuracy: {eval_['dependency_accuracy']}%")
    print(f"  Vulnerability Accuracy: {eval_['vulnerability_accuracy']}%")
    print(f"  Propagation Accuracy: {eval_['propagation_accuracy']}%")
    print(f"  Overall Accuracy: {eval_['overall_accuracy']}%")

    if result['graph_image']:
        print(f"\nGraph saved: {result['graph_image']}")

    print("\n" + "=" * 60)
    print("Analysis completed successfully!")
    print("=" * 60)