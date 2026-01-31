# Jenkins CI/CD Security Pipeline Specification
## Free/Open-Source Tools Only

---

## 1. เครื่องมือที่เลือก (Free/Open-Source Only)

| Category | Tool | License | Purpose |
|----------|------|---------|---------|
| **SAST** | Semgrep | LGPL-2.1 | Static code analysis |
| **SCA** | Trivy | Apache-2.0 | Dependency & vulnerability scanning |
| **SCA** | OWASP Dependency-Check | Apache-2.0 | Known CVE detection |
| **Secrets Detection** | Gitleaks | MIT | Detect hardcoded secrets |
| **Secrets Detection** | git-secrets | Apache-2.0 | Pre-commit secret scanning |
| **IaC Scanning** | Checkov | Apache-2.0 | Terraform/K8s/CloudFormation |
| **IaC Scanning** | TFSec | MIT | Terraform-specific security |
| **Container Scanning** | Trivy | Apache-2.0 | Container image vulnerabilities |
| **Container Scanning** | Grype | Apache-2.0 | Image CVE scanning |
| **DAST** | OWASP ZAP | Apache-2.0 | Dynamic application testing |
| **SBOM Generation** | Syft | Apache-2.0 | SBOM creation (CycloneDX/SPDX) |
| **License Scanning** | Trivy | Apache-2.0 | License compliance check |

---

## 2. Pipeline Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          JENKINS PIPELINE STAGES                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐  │
│  │  Stage 1 │──▶│  Stage 2 │──▶│  Stage 3 │──▶│  Stage 4 │──▶│  Stage 5 │  │
│  │  Checkout│   │Pre-Build │   │  Build   │   │ Post-    │   │  Deploy  │  │
│  │  & Init  │   │  Scans   │   │ & Scan   │   │ Build    │   │  & DAST  │  │
│  └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘  │
│       │              │              │              │              │         │
│       ▼              ▼              ▼              ▼              ▼         │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐  │
│  │ Git Clone│   │ Gitleaks │   │ Semgrep  │   │ Trivy    │   │OWASP ZAP │  │
│  │ Env Setup│   │ Checkov  │   │ Dep-Check│   │ Container│   │ Full Scan│  │
│  │          │   │ TFSec    │   │ Syft SBOM│   │ Grype    │   │          │  │
│  └──────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Gating Policy (Block/Warn/Accept)

```yaml
gating_policy:
  # BLOCK - Fail pipeline immediately
  block:
    - secrets_detected: true           # Any secret found = immediate block
    - critical_cve: true               # CVSS >= 9.0
    - high_cve_direct_dependency: true # CVSS >= 7.0 in direct deps
    - iac_public_exposure: true        # S3 public, open security groups
    - malware_detected: true
    
  # WARN - Create ticket, continue pipeline  
  warn:
    - medium_cve: true                 # CVSS 4.0-6.9
    - high_cve_transitive: true        # High CVE in indirect deps
    - minor_iac_misconfiguration: true
    - license_warning: true            # Non-approved license
    
  # ACCEPT with exception
  accept_with_exception:
    - low_severity_findings: true      # CVSS < 4.0
    - known_false_positive: true       # Documented in .trivyignore/.semgrepignore
    - exception_workflow:
        requires: ["security_team_approval", "ttl_max_90_days", "jira_ticket"]
```

---

## 4. Jenkins Pipeline (Jenkinsfile)

```groovy
pipeline {
    agent any
    
    environment {
        // Tool versions
        TRIVY_VERSION = '0.49.0'
        SEMGREP_VERSION = '1.60.0'
        GITLEAKS_VERSION = '8.18.0'
        GRYPE_VERSION = '0.74.0'
        SYFT_VERSION = '0.100.0'
        ZAP_VERSION = '2.14.0'
        
        // Thresholds
        CRITICAL_THRESHOLD = 0
        HIGH_THRESHOLD = 0
        MEDIUM_THRESHOLD = 10
        
        // Paths
        REPORTS_DIR = 'security-reports'
        SBOM_DIR = 'sbom'
        
        // Target app (staging)
        TARGET_URL = "${params.TARGET_URL ?: 'http://staging.example.com'}"
        
        // Docker image
        DOCKER_IMAGE = "${params.DOCKER_IMAGE ?: 'myapp'}"
        DOCKER_TAG = "${BUILD_NUMBER}"
    }
    
    options {
        timeout(time: 60, unit: 'MINUTES')
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }
    
    parameters {
        string(name: 'TARGET_URL', defaultValue: 'http://staging.example.com', description: 'Target URL for DAST')
        string(name: 'DOCKER_IMAGE', defaultValue: 'myapp', description: 'Docker image name')
        booleanParam(name: 'SKIP_DAST', defaultValue: false, description: 'Skip DAST scan')
        booleanParam(name: 'FULL_SCAN', defaultValue: false, description: 'Run full deep scan')
    }
    
    stages {
        
        //=======================================================================
        // STAGE 1: CHECKOUT & INITIALIZATION
        //=======================================================================
        stage('Checkout & Init') {
            steps {
                cleanWs()
                checkout scm
                
                sh '''
                    mkdir -p ${REPORTS_DIR} ${SBOM_DIR}
                    echo "Pipeline started at $(date)"
                    echo "Commit: $(git rev-parse HEAD)"
                    echo "Branch: $(git rev-parse --abbrev-ref HEAD)"
                '''
                
                // Install tools if not present
                script {
                    installSecurityTools()
                }
            }
        }
        
        //=======================================================================
        // STAGE 2: PRE-BUILD SCANS (Shift-Left)
        //=======================================================================
        stage('Pre-Build Security Scans') {
            parallel {
                
                //---------------------------------------------------------------
                // 2.1 SECRETS DETECTION (Gitleaks)
                //---------------------------------------------------------------
                stage('Secrets Detection') {
                    steps {
                        script {
                            def status = sh(
                                script: '''
                                    gitleaks detect \
                                        --source . \
                                        --report-format json \
                                        --report-path ${REPORTS_DIR}/gitleaks-report.json \
                                        --verbose 2>&1 | tee ${REPORTS_DIR}/gitleaks.log
                                ''',
                                returnStatus: true
                            )
                            
                            if (status != 0) {
                                // Check if secrets found
                                def secretsFound = sh(
                                    script: "cat ${REPORTS_DIR}/gitleaks-report.json | jq '. | length'",
                                    returnStdout: true
                                ).trim().toInteger()
                                
                                if (secretsFound > 0) {
                                    error("❌ BLOCKED: ${secretsFound} secrets detected! Pipeline halted.")
                                }
                            }
                            echo "✅ No secrets detected"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/gitleaks-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 2.2 IaC SCANNING (Checkov)
                //---------------------------------------------------------------
                stage('IaC Security Scan') {
                    when {
                        anyOf {
                            changeset "**/*.tf"
                            changeset "**/*.yaml"
                            changeset "**/*.yml"
                            changeset "**/Dockerfile"
                            expression { params.FULL_SCAN }
                        }
                    }
                    steps {
                        script {
                            sh '''
                                checkov \
                                    --directory . \
                                    --output json \
                                    --output-file-path ${REPORTS_DIR}/checkov-report.json \
                                    --soft-fail \
                                    --skip-check CKV_DOCKER_2,CKV_DOCKER_3 \
                                    || true
                            '''
                            
                            // Parse and check critical findings
                            def criticalCount = sh(
                                script: '''
                                    cat ${REPORTS_DIR}/checkov-report.json | \
                                    jq '[.results.failed_checks[] | select(.check_result.result == "FAILED" and .severity == "CRITICAL")] | length'
                                ''',
                                returnStdout: true
                            ).trim().toInteger()
                            
                            if (criticalCount > 0) {
                                error("❌ BLOCKED: ${criticalCount} critical IaC misconfigurations found!")
                            }
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/checkov-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 2.3 IaC SCANNING - Terraform specific (TFSec)
                //---------------------------------------------------------------
                stage('Terraform Security') {
                    when {
                        anyOf {
                            changeset "**/*.tf"
                            expression { params.FULL_SCAN }
                        }
                    }
                    steps {
                        sh '''
                            tfsec . \
                                --format json \
                                --out ${REPORTS_DIR}/tfsec-report.json \
                                --soft-fail \
                                || true
                        '''
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/tfsec-report.json", allowEmptyArchive: true
                        }
                    }
                }
            }
        }
        
        //=======================================================================
        // STAGE 3: BUILD & CODE ANALYSIS
        //=======================================================================
        stage('Build & Code Analysis') {
            parallel {
                
                //---------------------------------------------------------------
                // 3.1 SAST - SEMGREP
                //---------------------------------------------------------------
                stage('SAST - Semgrep') {
                    steps {
                        script {
                            sh '''
                                semgrep scan \
                                    --config auto \
                                    --config p/security-audit \
                                    --config p/secrets \
                                    --config p/owasp-top-ten \
                                    --json \
                                    --output ${REPORTS_DIR}/semgrep-report.json \
                                    . || true
                            '''
                            
                            // Count findings by severity
                            def findings = readJSON file: "${REPORTS_DIR}/semgrep-report.json"
                            def criticals = findings.results.findAll { it.extra?.severity == 'ERROR' }.size()
                            def highs = findings.results.findAll { it.extra?.severity == 'WARNING' }.size()
                            
                            echo "Semgrep findings - Critical: ${criticals}, High: ${highs}"
                            
                            if (criticals > CRITICAL_THRESHOLD) {
                                error("❌ BLOCKED: ${criticals} critical SAST findings!")
                            }
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/semgrep-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 3.2 SCA - DEPENDENCY CHECK
                //---------------------------------------------------------------
                stage('SCA - Dependency Check') {
                    steps {
                        script {
                            sh '''
                                trivy fs \
                                    --scanners vuln \
                                    --format json \
                                    --output ${REPORTS_DIR}/trivy-fs-report.json \
                                    --severity CRITICAL,HIGH,MEDIUM \
                                    . || true
                            '''
                            
                            // Also run OWASP Dependency-Check for comprehensive coverage
                            sh '''
                                dependency-check \
                                    --scan . \
                                    --format JSON \
                                    --out ${REPORTS_DIR} \
                                    --prettyPrint \
                                    --failOnCVSS 9 \
                                    || true
                            '''
                            
                            // Parse Trivy results
                            def trivyReport = readJSON file: "${REPORTS_DIR}/trivy-fs-report.json"
                            def criticalVulns = 0
                            def highVulns = 0
                            
                            trivyReport.Results?.each { result ->
                                result.Vulnerabilities?.each { vuln ->
                                    if (vuln.Severity == 'CRITICAL') criticalVulns++
                                    if (vuln.Severity == 'HIGH') highVulns++
                                }
                            }
                            
                            echo "Dependency vulnerabilities - Critical: ${criticalVulns}, High: ${highVulns}"
                            
                            if (criticalVulns > CRITICAL_THRESHOLD) {
                                error("❌ BLOCKED: ${criticalVulns} critical dependency vulnerabilities!")
                            }
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/trivy-fs-report.json", allowEmptyArchive: true
                            archiveArtifacts artifacts: "${REPORTS_DIR}/dependency-check-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 3.3 SBOM GENERATION
                //---------------------------------------------------------------
                stage('SBOM Generation') {
                    steps {
                        sh '''
                            # Generate SBOM in CycloneDX format
                            syft . \
                                --output cyclonedx-json=${SBOM_DIR}/sbom-cyclonedx.json \
                                --output spdx-json=${SBOM_DIR}/sbom-spdx.json
                            
                            echo "SBOM generated at $(date)"
                            echo "Packages found: $(cat ${SBOM_DIR}/sbom-cyclonedx.json | jq '.components | length')"
                        '''
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${SBOM_DIR}/*.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 3.4 LICENSE SCANNING
                //---------------------------------------------------------------
                stage('License Compliance') {
                    steps {
                        script {
                            sh '''
                                trivy fs \
                                    --scanners license \
                                    --format json \
                                    --output ${REPORTS_DIR}/license-report.json \
                                    . || true
                            '''
                            
                            // Check for problematic licenses
                            def blockedLicenses = ['GPL-3.0', 'AGPL-3.0', 'SSPL-1.0']
                            def licenseReport = readJSON file: "${REPORTS_DIR}/license-report.json"
                            
                            def problematic = []
                            licenseReport.Results?.each { result ->
                                result.Licenses?.each { lic ->
                                    if (blockedLicenses.contains(lic.Name)) {
                                        problematic << "${lic.PkgName}: ${lic.Name}"
                                    }
                                }
                            }
                            
                            if (problematic.size() > 0) {
                                echo "⚠️ WARNING: Problematic licenses found: ${problematic.join(', ')}"
                                // Create ticket instead of blocking
                                createJiraTicket("License Warning", problematic.join('\n'))
                            }
                        }
                    }
                }
            }
        }
        
        //=======================================================================
        // STAGE 4: CONTAINER BUILD & SCAN
        //=======================================================================
        stage('Container Build & Scan') {
            stages {
                
                //---------------------------------------------------------------
                // 4.1 DOCKER BUILD
                //---------------------------------------------------------------
                stage('Docker Build') {
                    steps {
                        sh '''
                            docker build \
                                -t ${DOCKER_IMAGE}:${DOCKER_TAG} \
                                -t ${DOCKER_IMAGE}:latest \
                                --label "git.commit=$(git rev-parse HEAD)" \
                                --label "build.number=${BUILD_NUMBER}" \
                                .
                        '''
                    }
                }
                
                //---------------------------------------------------------------
                // 4.2 CONTAINER IMAGE SCAN (Trivy)
                //---------------------------------------------------------------
                stage('Container Scan - Trivy') {
                    steps {
                        script {
                            sh '''
                                trivy image \
                                    --format json \
                                    --output ${REPORTS_DIR}/trivy-image-report.json \
                                    --severity CRITICAL,HIGH,MEDIUM \
                                    --ignore-unfixed \
                                    ${DOCKER_IMAGE}:${DOCKER_TAG}
                            '''
                            
                            def report = readJSON file: "${REPORTS_DIR}/trivy-image-report.json"
                            def criticals = 0
                            
                            report.Results?.each { result ->
                                result.Vulnerabilities?.each { vuln ->
                                    if (vuln.Severity == 'CRITICAL') criticals++
                                }
                            }
                            
                            if (criticals > CRITICAL_THRESHOLD) {
                                error("❌ BLOCKED: ${criticals} critical vulnerabilities in container image!")
                            }
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/trivy-image-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 4.3 CONTAINER IMAGE SCAN (Grype - secondary)
                //---------------------------------------------------------------
                stage('Container Scan - Grype') {
                    steps {
                        sh '''
                            grype ${DOCKER_IMAGE}:${DOCKER_TAG} \
                                --output json \
                                --file ${REPORTS_DIR}/grype-report.json \
                                || true
                        '''
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/grype-report.json", allowEmptyArchive: true
                        }
                    }
                }
                
                //---------------------------------------------------------------
                // 4.4 CONTAINER SBOM
                //---------------------------------------------------------------
                stage('Container SBOM') {
                    steps {
                        sh '''
                            syft ${DOCKER_IMAGE}:${DOCKER_TAG} \
                                --output cyclonedx-json=${SBOM_DIR}/container-sbom.json
                        '''
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${SBOM_DIR}/container-sbom.json", allowEmptyArchive: true
                        }
                    }
                }
            }
        }
        
        //=======================================================================
        // STAGE 5: DEPLOY TO STAGING & DAST
        //=======================================================================
        stage('Deploy & DAST') {
            when {
                not { expression { params.SKIP_DAST } }
            }
            stages {
                
                //---------------------------------------------------------------
                // 5.1 DEPLOY TO STAGING
                //---------------------------------------------------------------
                stage('Deploy to Staging') {
                    steps {
                        sh '''
                            # Deploy to staging environment
                            docker-compose -f docker-compose.staging.yml up -d
                            
                            # Wait for app to be ready
                            echo "Waiting for application to start..."
                            sleep 30
                            
                            # Health check
                            curl -f ${TARGET_URL}/health || exit 1
                        '''
                    }
                }
                
                //---------------------------------------------------------------
                // 5.2 DAST - OWASP ZAP
                //---------------------------------------------------------------
                stage('DAST - OWASP ZAP') {
                    steps {
                        script {
                            // Run ZAP in Docker
                            sh '''
                                docker run --rm \
                                    -v $(pwd)/${REPORTS_DIR}:/zap/wrk:rw \
                                    --network host \
                                    ghcr.io/zaproxy/zaproxy:${ZAP_VERSION} \
                                    zap-baseline.py \
                                    -t ${TARGET_URL} \
                                    -J zap-report.json \
                                    -r zap-report.html \
                                    -I \
                                    || true
                            '''
                            
                            // For full scan (nightly)
                            if (params.FULL_SCAN) {
                                sh '''
                                    docker run --rm \
                                        -v $(pwd)/${REPORTS_DIR}:/zap/wrk:rw \
                                        --network host \
                                        ghcr.io/zaproxy/zaproxy:${ZAP_VERSION} \
                                        zap-full-scan.py \
                                        -t ${TARGET_URL} \
                                        -J zap-full-report.json \
                                        -r zap-full-report.html \
                                        -I \
                                        || true
                                '''
                            }
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/zap-*.json", allowEmptyArchive: true
                            archiveArtifacts artifacts: "${REPORTS_DIR}/zap-*.html", allowEmptyArchive: true
                        }
                    }
                }
            }
        }
        
        //=======================================================================
        // STAGE 6: CONSOLIDATE REPORTS
        //=======================================================================
        stage('Consolidate Reports') {
            steps {
                script {
                    // Generate consolidated security report
                    sh '''
                        cat > ${REPORTS_DIR}/security-summary.json << EOF
{
  "build_number": "${BUILD_NUMBER}",
  "commit": "$(git rev-parse HEAD)",
  "branch": "$(git rev-parse --abbrev-ref HEAD)",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "scanners": {
    "secrets": "gitleaks",
    "sast": "semgrep",
    "sca": ["trivy", "dependency-check"],
    "iac": ["checkov", "tfsec"],
    "container": ["trivy", "grype"],
    "dast": "owasp-zap",
    "sbom": "syft"
  }
}
EOF
                    '''
                    
                    // Generate HTML dashboard
                    generateSecurityDashboard()
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: "${REPORTS_DIR}/**/*", allowEmptyArchive: true
                    publishHTML(target: [
                        allowMissing: true,
                        alwaysLinkToLastBuild: true,
                        keepAll: true,
                        reportDir: REPORTS_DIR,
                        reportFiles: 'security-dashboard.html',
                        reportName: 'Security Dashboard'
                    ])
                }
            }
        }
    }
    
    //===========================================================================
    // POST ACTIONS
    //===========================================================================
    post {
        always {
            // Cleanup
            sh '''
                docker-compose -f docker-compose.staging.yml down || true
                docker rmi ${DOCKER_IMAGE}:${DOCKER_TAG} || true
            '''
            
            // Archive all reports
            archiveArtifacts artifacts: "${REPORTS_DIR}/**/*,${SBOM_DIR}/**/*", allowEmptyArchive: true
        }
        
        failure {
            // Notify on failure
            script {
                sendSlackNotification('FAILURE')
            }
        }
        
        success {
            script {
                sendSlackNotification('SUCCESS')
            }
        }
    }
}

//===============================================================================
// HELPER FUNCTIONS
//===============================================================================

def installSecurityTools() {
    sh '''
        # Check and install tools if missing
        
        # Gitleaks
        if ! command -v gitleaks &> /dev/null; then
            wget -qO- https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz | tar xz -C /usr/local/bin gitleaks
        fi
        
        # Trivy
        if ! command -v trivy &> /dev/null; then
            wget -qO- https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz | tar xz -C /usr/local/bin trivy
        fi
        
        # Semgrep (via pip)
        if ! command -v semgrep &> /dev/null; then
            pip3 install semgrep==${SEMGREP_VERSION}
        fi
        
        # Checkov (via pip)
        if ! command -v checkov &> /dev/null; then
            pip3 install checkov
        fi
        
        # TFSec
        if ! command -v tfsec &> /dev/null; then
            curl -s https://raw.githubusercontent.com/aquasecurity/tfsec/master/scripts/install_linux.sh | bash
        fi
        
        # Grype
        if ! command -v grype &> /dev/null; then
            curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
        fi
        
        # Syft
        if ! command -v syft &> /dev/null; then
            curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
        fi
        
        # OWASP Dependency-Check
        if ! command -v dependency-check &> /dev/null; then
            wget -qO /tmp/dc.zip https://github.com/jeremylong/DependencyCheck/releases/download/v9.0.9/dependency-check-9.0.9-release.zip
            unzip -q /tmp/dc.zip -d /opt/
            ln -sf /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check
        fi
        
        echo "All security tools installed"
    '''
}

def generateSecurityDashboard() {
    writeFile file: "${REPORTS_DIR}/security-dashboard.html", text: """
<!DOCTYPE html>
<html>
<head>
    <title>Security Scan Dashboard - Build #${BUILD_NUMBER}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .header { background: #1a1a2e; color: white; padding: 20px; border-radius: 8px; }
        .card { background: white; padding: 20px; margin: 15px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .status-pass { color: #27ae60; font-weight: bold; }
        .status-fail { color: #e74c3c; font-weight: bold; }
        .status-warn { color: #f39c12; font-weight: bold; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #34495e; color: white; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Security Scan Dashboard</h1>
        <p>Build #${BUILD_NUMBER} | ${new Date().format('yyyy-MM-dd HH:mm:ss')}</p>
    </div>
    
    <div class="card">
        <h2>📋 Scan Summary</h2>
        <table>
            <tr><th>Scanner</th><th>Type</th><th>Report</th></tr>
            <tr><td>Gitleaks</td><td>Secrets</td><td><a href="gitleaks-report.json">View</a></td></tr>
            <tr><td>Semgrep</td><td>SAST</td><td><a href="semgrep-report.json">View</a></td></tr>
            <tr><td>Trivy</td><td>SCA/Container</td><td><a href="trivy-fs-report.json">View</a></td></tr>
            <tr><td>Checkov</td><td>IaC</td><td><a href="checkov-report.json">View</a></td></tr>
            <tr><td>OWASP ZAP</td><td>DAST</td><td><a href="zap-report.html">View</a></td></tr>
        </table>
    </div>
    
    <div class="card">
        <h2>📦 SBOM Artifacts</h2>
        <ul>
            <li><a href="../sbom/sbom-cyclonedx.json">CycloneDX SBOM</a></li>
            <li><a href="../sbom/sbom-spdx.json">SPDX SBOM</a></li>
            <li><a href="../sbom/container-sbom.json">Container SBOM</a></li>
        </ul>
    </div>
</body>
</html>
"""
}

def createJiraTicket(String title, String description) {
    // Placeholder - integrate with your Jira API
    echo "Would create Jira ticket: ${title}"
}

def sendSlackNotification(String status) {
    // Placeholder - integrate with Slack webhook
    echo "Pipeline ${status}: Build #${BUILD_NUMBER}"
}
```

---

## 5. Tool Installation Script (Standalone)

```bash
#!/bin/bash
# install-security-tools.sh
# Run once to set up Jenkins agent

set -e

echo "Installing security scanning tools..."

# Gitleaks
GITLEAKS_VERSION="8.18.0"
wget -qO- "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | \
    tar xz -C /usr/local/bin gitleaks

# Trivy
TRIVY_VERSION="0.49.0"
wget -qO- "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" | \
    tar xz -C /usr/local/bin trivy

# Semgrep
pip3 install semgrep

# Checkov
pip3 install checkov

# TFSec
curl -s https://raw.githubusercontent.com/aquasecurity/tfsec/master/scripts/install_linux.sh | bash

# Grype
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Syft
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# OWASP Dependency-Check
DC_VERSION="9.0.9"
wget -qO /tmp/dc.zip "https://github.com/jeremylong/DependencyCheck/releases/download/v${DC_VERSION}/dependency-check-${DC_VERSION}-release.zip"
unzip -q /tmp/dc.zip -d /opt/
ln -sf /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check
rm /tmp/dc.zip

echo "✅ All tools installed successfully"

# Verify
echo "Verifying installations..."
gitleaks version
trivy version
semgrep --version
checkov --version
tfsec --version
grype version
syft version
dependency-check --version
```

---

## 6. Ignore Files (False Positive Tuning)

### `.trivyignore`
```
# Known acceptable vulnerabilities
CVE-2023-XXXXX

# Test dependencies
CVE-2022-XXXXX
```

### `.semgrepignore`
```
# Ignore test files
*_test.go
*_test.py
test/**
tests/**
__tests__/**

# Ignore vendor/dependencies
vendor/
node_modules/
```

### `.gitleaksignore`
```
# Ignore test fixtures
test/fixtures/fake-api-key.txt

# Known safe patterns
# <commit-hash>:<file-path>:<rule-id>
```

---

## 7. Quick Start Commands for Claude Code

```bash
# 1. Clone this Jenkinsfile to your repo
cp Jenkinsfile /path/to/your/repo/

# 2. Install tools on Jenkins agent
chmod +x install-security-tools.sh
./install-security-tools.sh

# 3. Create Jenkins Pipeline job
# - New Item > Pipeline
# - Pipeline from SCM > Git
# - Script path: Jenkinsfile

# 4. Test individual tools locally
gitleaks detect --source . --verbose
semgrep scan --config auto .
trivy fs --scanners vuln .
checkov --directory .

# 5. Run full pipeline
# Trigger from Jenkins UI or via webhook
```

---

## 8. Summary: Tools Selected

| Tool | Version | License | Download Size | Purpose |
|------|---------|---------|---------------|---------|
| **Gitleaks** | 8.18.0 | MIT | ~15 MB | Secret detection |
| **Semgrep** | 1.60.0 | LGPL-2.1 | ~100 MB | SAST |
| **Trivy** | 0.49.0 | Apache-2.0 | ~50 MB | SCA + Container |
| **Checkov** | Latest | Apache-2.0 | ~50 MB | IaC scanning |
| **TFSec** | Latest | MIT | ~30 MB | Terraform |
| **Grype** | 0.74.0 | Apache-2.0 | ~30 MB | Container scan |
| **Syft** | 0.100.0 | Apache-2.0 | ~30 MB | SBOM |
| **OWASP ZAP** | 2.14.0 | Apache-2.0 | ~500 MB | DAST |
| **Dependency-Check** | 9.0.9 | Apache-2.0 | ~200 MB | SCA |

**Total: ~1 GB storage required on Jenkins agent**

---

*Document generated for Claude Code demo. Ready for implementation.*
