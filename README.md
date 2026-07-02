# RepoVulnGuard - GitHub Dependency & Vulnerability Analysis System

## Description
This project analyzes GitHub organization repositories to identify dependencies, detect common libraries, and evaluate potential security vulnerabilities. It builds a dependency network graph, checks libraries against the OSV (Open Source Vulnerabilities) database, and simulates how vulnerabilities can propagate across repositories.

## Technologies Used
- **Python 3.11+** — Core programming language
- **Flask** — Web framework for the UI dashboard
- **GitHub REST API** — Fetches repositories and SBOM (Software Bill of Materials)
- **OSV API** — Open Source Vulnerability database lookup
- **NetworkX** — Builds and analyzes dependency graphs
- **Matplotlib** — Generates dependency graph visualizations
- **Requests** — HTTP client for API calls
- **Certifi** — SSL certificate bundle for secure connections
- **Docker** — Containerized deployment

## Features
- Fetch repositories from any public GitHub organization
- Extract dependencies using GitHub SBOM API
- Build and visualize dependency graph using NetworkX
- Identify commonly used libraries across repositories
- Perform network centrality analysis
- Detect known vulnerabilities via OSV API
- Simulate vulnerability propagation through the dependency graph
- Suggest fix/upgrade versions for each vulnerability
- Generate dependency graph visualization (PNG)
- System evaluation metrics with visual progress bars
- **CLI mode** — Run from command line
- **Web UI mode** — Interactive Flask dashboard
- **Docker support** — Containerized deployment

## Project Structure

```
RepoVulnGuard/
├── analysis.py              # Core analysis engine (CLI + library)
├── app.py                   # Flask web application
├── Dockerfile               # Docker build instructions
├── requirements.txt         # Python dependencies
├── .gitignore               # Git ignore rules
├── .dockerignore            # Docker build ignore rules
├── README.md                # This file
├── templates/
│   ├── index.html           # Main web UI template
│   └── error.html           # Error page template
└── static/
    └── style.css            # UI stylesheet
```

---

## How to Run (Without Docker)

### Prerequisites
- Python 3.11 or higher installed
- Git installed
- A GitHub Personal Access Token (classic) with `repo` and `read:org` scopes

### Step 1: Clone the repository
```bash
git clone https://github.com/your-username/your-repo-name.git
cd your-repo-name
```

### Step 2: Install dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Set GitHub Token

**Windows Command Prompt:**
```cmd
set GITHUB_TOKEN=your_token_here
```

**Windows PowerShell:**
```powershell
$env:GITHUB_TOKEN="your_token_here"
```

**Linux / macOS:**
```bash
export GITHUB_TOKEN=your_token_here
```

### Step 4a: Run in CLI Mode
```bash
python analysis.py <organization_name>
```
Example:
```bash
python analysis.py google
```

### Step 4b: Run in Web UI Mode
```bash
python app.py
```
Then open **http://localhost:5000** in your browser.

---

## How to Run (Using Docker)

### Step 1: Build Docker image
```bash
docker build -t github-analysis .
```

### Step 2a: Run CLI mode in Docker
```bash
docker run -e GITHUB_TOKEN=your_token_here github-analysis python analysis.py google
```

### Step 2b: Run Web UI mode in Docker
```bash
docker run -p 5000:5000 -e GITHUB_TOKEN=your_token_here github-analysis
```
Then open **http://localhost:5000** in your browser.

---

## Output
- **List of repositories** analyzed from the organization
- **Common libraries** used across multiple repositories
- **Network analysis** results (betweenness centrality)
- **Vulnerability reports** with CVE/GHSA identifiers and fix version suggestions
- **Dependency graph image** — saved to `static/dependency_graph.png`
- **Evaluation metrics** — dependency accuracy, vulnerability detection, propagation coverage
- **Logs** — `analysis.log` and `app.log` for debugging

## API Integrations

### GitHub REST API
- `GET /orgs/{org}/repos` — Fetches repositories (paginated, filtered by non-fork, non-archived)
- `GET /repos/{owner}/{repo}/dependency-graph/sbom` — Fetches SBOM (Software Bill of Materials)

### OSV API
- `POST https://api.osv.dev/v1/query` — Queries vulnerabilities for each detected library

## Security Notes
- **Never** hardcode your GitHub Personal Access Token in source code
- Always use environment variables (`GITHUB_TOKEN`)
- The Flask app includes security headers (CSP, X-Frame-Options, X-Content-Type-Options)
- Input validation is performed on organization names

## Error Handling & Logging
- All API calls include retry logic with exponential backoff
- Detailed logging to both console and `analysis.log` / `app.log`
- Bare `except:` clauses replaced with proper `except Exception` handlers
- Flask route includes try/except with user-friendly error messages
- 404 and 500 error handlers for the web UI

## Possible Errors & Solutions

| Error | Cause | Solution |
|-------|-------|----------|
| `GITHUB_TOKEN not set` | Missing environment variable | Set `GITHUB_TOKEN` before running |
| `403 Forbidden` | Token lacks permissions | Add `repo` and `read:org` scopes to your token |
| `404 Not Found` | Organization doesn't exist | Check the organization name spelling |
| `No repositories found` | Org is empty or all repos are archived | Try a different organization |
| `Rate limited (429)` | GitHub API rate limit exceeded | Wait 1 hour or use a token with higher limits |
| `TemplateNotFound` | Missing HTML templates | Ensure `templates/index.html` exists |

## Improvements for Final-Year Submission
This project is suitable for final-year submission. Potential enhancements:
1. Add database persistence (SQLite/PostgreSQL) for historical analysis
2. Implement user authentication for multi-tenant usage
3. Add email/Slack notifications for new vulnerabilities
4. Support private repository analysis with proper auth
5. Add CI/CD pipeline integration (GitHub Actions)
6. Implement real-time webhook-based monitoring
7. Support more package ecosystems (NuGet, Cargo, etc.)
8. Add export functionality (PDF, CSV, JSON reports)

## Author
**Priya** (Original Concept & Development)  
**RepoVulnGuard Team** (Enhancement & Finalization)

## License
This project is created for educational purposes as a final-year engineering project.
