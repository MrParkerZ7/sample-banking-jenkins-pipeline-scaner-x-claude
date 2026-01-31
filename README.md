# :shield: Jenkins Security Pipeline Demo

A demonstration project showcasing a comprehensive CI/CD security pipeline using Jenkins and free/open-source security tools.

---

## :bookmark_tabs: Overview

This project provides:
- :whale: **Jenkins** with pre-installed security scanning tools
- :bank: **Sample Node.js/TypeScript application** (vulnerable banking API for demo)
- :page_facing_up: **Jenkinsfile** with complete security pipeline

---

## :wrench: Security Tools Included

| Tool | Purpose | License |
|------|---------|---------|
| :key: Gitleaks | Secret detection | MIT |
| :mag: Semgrep | SAST (Static Analysis) | LGPL-2.1 |
| :shield: Trivy | SCA + Container scanning | Apache-2.0 |
| :beetle: OWASP Dependency-Check | CVE detection | Apache-2.0 |
| :clipboard: Checkov | IaC scanning | Apache-2.0 |
| :earth_americas: TFSec | Terraform security | MIT |
| :package: Grype | Container CVE scanning | Apache-2.0 |
| :scroll: Syft | SBOM generation | Apache-2.0 |
| :zap: OWASP ZAP | DAST (Dynamic Analysis) | Apache-2.0 |
| :bar_chart: SonarQube | Code Quality & Security | LGPL-3.0 |

---

## :file_folder: Project Structure

```
.
├── docker-compose.yml          # Jenkins + app + database setup
├── jenkins/
│   ├── Dockerfile              # Custom Jenkins image with security tools
│   └── plugins.txt             # Jenkins plugins to install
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
    └── jenkins-security-pipeline-spec.md
```

---

## :rocket: Quick Start

### Prerequisites

- :whale: Docker Desktop installed
- :package: Docker Compose v2+
- :floppy_disk: 4GB+ RAM available for containers

### 1. Start Services

```bash
# Clone the repository
git clone https://github.com/MrParkerZ7/sample-banking-jenkins-pipeline-scaner-x-claude.git
cd sample-banking-jenkins-pipeline-scaner-x-claude

# Start all services
docker-compose up -d

# View Jenkins logs
docker-compose logs -f jenkins
```

### 2. Unlock Jenkins

1. Open http://localhost:8080
2. Get the initial admin password:
   ```bash
   docker exec jenkins-security sh -c "cat /var/jenkins_home/secrets/initialAdminPassword"
   ```
3. Paste the password and click **Continue**

### 3. Setup Jenkins

1. Select **"Install suggested plugins"** and wait for installation
2. Create your admin user (or click "Skip and continue as admin")
3. Set Jenkins URL: `http://localhost:8080/`
4. Click **"Start using Jenkins"**

### 4. Create Pipeline Job

1. Click **"New Item"**
2. Enter name: `security-pipeline-demo`
3. Select **"Pipeline"** and click OK
4. Scroll to **Pipeline** section:
   - Definition: `Pipeline script from SCM`
   - SCM: `Git`
   - Repository URL: `/var/jenkins_home/workspace/vulnerable-app`
   - Branch: `*/master` or `*/main`
   - Script Path: `Jenkinsfile`
5. Click **Save**
6. Click **"Build Now"** to run the pipeline

---

## :gear: Pipeline Stages

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│   :one:      │   │   :two:      │   │   :three:    │   │   :four:     │   │   :five:     │
│  Checkout    │──▶│  Pre-Build   │──▶│    Build     │──▶│  Container   │──▶│    DAST      │
│   & Init     │   │    Scans     │   │   & SAST     │   │    Scan      │   │    Scan      │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
       │                  │                  │                  │                  │
       ▼                  ▼                  ▼                  ▼                  ▼
   Git Clone          Gitleaks           Semgrep            Trivy           OWASP ZAP
   Env Setup          Checkov          Dep-Check            Grype
                       TFSec           Syft SBOM
```

---

## :traffic_light: Gating Policy

| Severity | Action | Examples |
|----------|--------|----------|
| :red_circle: **BLOCK** | Fail pipeline | Secrets detected, Critical CVE (CVSS >= 9.0), Malware |
| :yellow_circle: **WARN** | Continue + Create ticket | Medium CVE, License issues, High CVE in transitive deps |
| :green_circle: **ACCEPT** | Log only | Low severity, Documented false positives |

---

## :bug: Sample Vulnerabilities (For Demo)

The `vulnerable-app` contains **intentional security issues** for scanners to detect:

| Vulnerability | File | Scanner |
|--------------|------|---------|
| :key: Hardcoded API keys | `src/config/database.ts` | Gitleaks |
| :syringe: SQL Injection | `src/routes/auth.ts` | Semgrep |
| :warning: Command Injection | `src/routes/accounts.ts` | Semgrep |
| :globe_with_meridians: SSRF | `src/routes/transfer.ts` | Semgrep |
| :package: Vulnerable dependencies | `package.json` | Trivy |
| :whale: Insecure Dockerfile | `Dockerfile` | Checkov |

> :warning: **Warning**: Do NOT use the vulnerable-app code in production!

---

## :link: Service URLs

| Service | URL | Credentials |
|---------|-----|-------------|
| :gear: Jenkins | http://localhost:8080 | (setup wizard) |
| :bar_chart: SonarQube | http://localhost:9000 | admin / admin |
| :bank: Vulnerable App | http://localhost:3000 | - |
| :elephant: PostgreSQL | localhost:5432 | admin / password123 |

---

## :bar_chart: Reports

Security reports are generated in `security-reports/`:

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

---

## :broom: Cleanup

```bash
# Stop all containers
docker-compose down

# Remove volumes (deletes Jenkins data)
docker-compose down -v

# Remove built images
docker-compose down --rmi local
```

---

## :sos: Troubleshooting

### Jenkins not starting
```bash
# Check logs
docker-compose logs jenkins

# Ensure sufficient memory
docker stats
```

### Get Jenkins password
```bash
docker exec jenkins-security sh -c "cat /var/jenkins_home/secrets/initialAdminPassword"
```

### Tools not found
```bash
# Rebuild Jenkins image
docker-compose build --no-cache jenkins
```

### Permission denied errors (Linux)
```bash
sudo chmod 666 /var/run/docker.sock
```

---

## :page_facing_up: License

This demo project is provided for **educational purposes only**. Individual tools retain their respective licenses.

---

## :books: References

- :link: [Jenkins Documentation](https://www.jenkins.io/doc/)
- :link: [Semgrep Rules](https://semgrep.dev/r)
- :link: [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- :link: [OWASP ZAP](https://www.zaproxy.org/)
- :link: [Gitleaks](https://github.com/gitleaks/gitleaks)
- :link: [Checkov](https://www.checkov.io/)
