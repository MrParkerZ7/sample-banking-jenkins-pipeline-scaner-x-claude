# :shield: Jenkins Security Pipeline Demo

A comprehensive CI/CD security pipeline using Jenkins and free/open-source security scanning tools.

**Repository:** [https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude](https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude)

---

## :camera: Pipeline in Action

![Jenkins Pipeline Running](docs/jenkins-pipline-running.png)

---

## :bookmark_tabs: Overview

This project provides:
- :whale: **Jenkins** with pre-installed security scanning tools
- :bar_chart: **SonarQube** for code quality and security analysis
- :bank: **Sample Node.js/TypeScript application** (vulnerable banking API for demo)
- :page_facing_up: **Jenkinsfile** with complete security pipeline

---

## :wrench: Security Tools Included

| Tool | Purpose | License |
|------|---------|---------|
| :key: Gitleaks | Secret detection | MIT |
| :mag: Semgrep | SAST (Static Analysis) | LGPL-2.1 |
| :bar_chart: SonarQube | Code Quality & SAST | LGPL-3.0 |
| :shield: Trivy | SCA + Container scanning | Apache-2.0 |
| :clipboard: Checkov | IaC scanning | Apache-2.0 |
| :earth_americas: TFSec | Terraform security | MIT |
| :package: Grype | Container CVE scanning | Apache-2.0 |
| :scroll: Syft | SBOM generation | Apache-2.0 |
| :zap: OWASP ZAP | DAST (Dynamic Analysis) | Apache-2.0 |

---

## :file_folder: Project Structure

```
.
├── docker-compose.yml          # All services (Jenkins, SonarQube, App, DBs)
├── jenkins/
│   ├── Dockerfile              # Custom Jenkins image with security tools
│   ├── plugins.txt             # Jenkins plugins to install
│   └── casc.yaml               # Jenkins Configuration as Code
├── vulnerable-app/             # Sample Node.js app (intentionally vulnerable)
│   ├── src/
│   │   ├── index.ts            # Main application
│   │   ├── routes/             # API routes with vulnerabilities
│   │   └── config/             # Config with hardcoded secrets
│   ├── Dockerfile
│   ├── package.json
│   └── tsconfig.json
├── Jenkinsfile                 # Security pipeline definition
└── docs/
    ├── jenkins-security-pipeline-spec.md
    └── jenkins-pipline-running.png
```

---

## :rocket: Complete Setup Guide

### Prerequisites

- :whale: Docker Desktop installed and running
- :package: Docker Compose v2+
- :floppy_disk: 8GB+ RAM recommended (Jenkins + SonarQube)
- :computer: Windows/macOS/Linux

---

### Step 1: Clone the Repository

```bash
git clone https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude.git
cd sample-banking-jenkins-pipeline-scaner-x-claude
```

---

### Step 2: Start All Services

```bash
# Start all containers (Jenkins, SonarQube, App, Databases)
docker-compose up -d

# Check container status
docker ps

# View Jenkins logs (wait for startup)
docker-compose logs -f jenkins
```

Wait until you see Jenkins is fully started (takes 2-3 minutes for first build).

---

### Step 3: Setup Jenkins

#### 3.1 Get Initial Admin Password

```bash
docker exec jenkins-security sh -c "cat /var/jenkins_home/secrets/initialAdminPassword"
```

#### 3.2 Access Jenkins

1. Open **http://localhost:8080**
2. Paste the initial admin password
3. Click **Continue**

#### 3.3 Install Plugins

1. Select **"Install suggested plugins"**
2. Wait for installation to complete (5-10 minutes)

#### 3.4 Create Admin User

1. Fill in admin user details (or click "Skip and continue as admin")
2. Set Jenkins URL: `http://localhost:8080/`
3. Click **"Save and Finish"**
4. Click **"Start using Jenkins"**

---

### Step 4: Setup SonarQube

#### 4.1 Access SonarQube

1. Open **http://localhost:9000**
2. Wait for SonarQube to fully start (takes 2-3 minutes)
3. Login with: `admin` / `admin`
4. Change password when prompted

#### 4.2 Create Project (Optional)

SonarQube will automatically create the project when the pipeline runs.

---

### Step 5: Create Jenkins Pipeline Job

#### 5.1 Create New Job

1. Click **"New Item"** (left sidebar)
2. Enter name: `security-pipeline`
3. Select **"Pipeline"**
4. Click **OK**

#### 5.2 Configure Pipeline

Scroll to the **Pipeline** section and configure:

| Setting | Value |
|---------|-------|
| **Definition** | `Pipeline script from SCM` |
| **SCM** | `Git` |
| **Repository URL** | `https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude.git` |
| **Branch Specifier** | `*/master` |
| **Script Path** | `Jenkinsfile` |

#### 5.3 Save and Build

1. Click **Save**
2. Click **"Build Now"** (left sidebar)
3. Click on build number (e.g., **#1**) to view progress
4. Click **"Console Output"** to see live logs

---

## :gear: Pipeline Stages

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│   Stage 1    │   │   Stage 2    │   │   Stage 3    │   │   Stage 4    │   │   Stage 5    │
│  Checkout    │──▶│  Pre-Build   │──▶│    Build     │──▶│  Container   │──▶│    DAST      │
│   & Init     │   │    Scans     │   │   & SAST     │   │    Scan      │   │    Scan      │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
       │                  │                  │                  │                  │
       ▼                  ▼                  ▼                  ▼                  ▼
   Git Clone          Gitleaks           Semgrep            Trivy           OWASP ZAP
   Env Setup          Checkov          SonarQube            Grype
                       TFSec            Trivy SCA
                                        Syft SBOM
```

---

## :traffic_light: Gating Policy

| Severity | Action | Examples |
|----------|--------|----------|
| :red_circle: **BLOCK** | Fail pipeline | Secrets detected, Critical CVE (CVSS >= 9.0), Malware |
| :yellow_circle: **WARN** | Continue + Log | Medium CVE, License issues, High CVE in transitive deps |
| :green_circle: **ACCEPT** | Log only | Low severity, Documented false positives |

---

## :link: Service URLs

| Service | URL | Default Credentials |
|---------|-----|---------------------|
| :gear: **Jenkins** | http://localhost:8080 | (initial password from command) |
| :bar_chart: **SonarQube** | http://localhost:9000 | admin / admin |
| :bank: **Vulnerable App** | http://localhost:3000 | - |
| :elephant: **PostgreSQL (App)** | localhost:5432 | admin / password123 |
| :elephant: **PostgreSQL (Sonar)** | localhost:5433 | sonar / sonar123 |

---

## :bug: Sample Vulnerabilities (For Demo)

The `vulnerable-app` contains **intentional security issues** for scanners to detect:

| Vulnerability | File | Scanner |
|--------------|------|---------|
| :key: Hardcoded API keys | `src/config/database.ts` | Gitleaks |
| :syringe: SQL Injection | `src/routes/auth.ts` | Semgrep, SonarQube |
| :warning: Command Injection | `src/routes/accounts.ts` | Semgrep, SonarQube |
| :globe_with_meridians: SSRF | `src/routes/transfer.ts` | Semgrep |
| :package: Vulnerable dependencies | `package.json` | Trivy |
| :whale: Insecure Dockerfile | `Dockerfile` | Checkov |

> :warning: **Warning**: Do NOT use the vulnerable-app code in production!

---

## :bar_chart: Security Reports

Reports are generated in `security-reports/` directory:

| Report | Scanner | Format |
|--------|---------|--------|
| `gitleaks-report.json` | Gitleaks | JSON |
| `semgrep-report.json` | Semgrep | JSON |
| `trivy-fs-report.json` | Trivy | JSON |
| `trivy-image-report.json` | Trivy | JSON |
| `checkov-report.json` | Checkov | JSON |
| `grype-report.json` | Grype | JSON |
| `zap-report.html` | OWASP ZAP | HTML |
| `sbom-cyclonedx.json` | Syft | CycloneDX |
| `sbom-spdx.json` | Syft | SPDX |

**SonarQube Dashboard:** http://localhost:9000/dashboard?id=vulnerable-banking-app

---

## :broom: Cleanup

```bash
# Stop all containers
docker-compose down

# Remove volumes (deletes all data)
docker-compose down -v

# Remove built images
docker-compose down --rmi local

# Full cleanup (removes everything)
docker-compose down -v --rmi all
```

---

## :sos: Troubleshooting

### Jenkins not starting
```bash
# Check logs
docker-compose logs jenkins

# Restart Jenkins
docker-compose restart jenkins

# Rebuild if needed
docker-compose build --no-cache jenkins
```

### Get Jenkins password
```bash
docker exec jenkins-security sh -c "cat /var/jenkins_home/secrets/initialAdminPassword"
```

### SonarQube not starting
```bash
# Check logs
docker-compose logs sonarqube

# SonarQube needs more memory - increase Docker Desktop RAM to 8GB+
```

### Permission denied errors (Linux)
```bash
sudo chmod 666 /var/run/docker.sock
```

### Container status check
```bash
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

---

## :page_facing_up: License

This demo project is provided for **educational purposes only**. Individual tools retain their respective licenses.

---

## :books: References

- :link: [Jenkins Documentation](https://www.jenkins.io/doc/)
- :link: [SonarQube Documentation](https://docs.sonarqube.org/)
- :link: [Semgrep Rules](https://semgrep.dev/r)
- :link: [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- :link: [OWASP ZAP](https://www.zaproxy.org/)
- :link: [Gitleaks](https://github.com/gitleaks/gitleaks)
- :link: [Checkov](https://www.checkov.io/)
- :link: [Grype](https://github.com/anchore/grype)
- :link: [Syft](https://github.com/anchore/syft)

---

## :handshake: Contributing

Feel free to submit issues and pull requests to improve this demo project.

**Repository:** [https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude](https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude)
