pipeline {
    agent any

    environment {
        // Thresholds
        CRITICAL_THRESHOLD = 0
        HIGH_THRESHOLD = 0
        MEDIUM_THRESHOLD = 10

        // Paths
        REPORTS_DIR = 'security-reports'
        SBOM_DIR = 'sbom'

        // Target app
        TARGET_URL = "${params.TARGET_URL ?: 'http://vulnerable-app:3000'}"

        // Docker image
        DOCKER_IMAGE = "${params.DOCKER_IMAGE ?: 'vulnerable-banking-app'}"
        DOCKER_TAG = "${BUILD_NUMBER}"

        // SonarQube
        SONAR_HOST_URL = "${params.SONAR_HOST_URL ?: 'http://sonarqube:9000'}"
        SONAR_PROJECT_KEY = "${params.SONAR_PROJECT_KEY ?: 'vulnerable-banking-app'}"
    }

    options {
        timeout(time: 60, unit: 'MINUTES')
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '10'))
        ansiColor('xterm')
    }

    parameters {
        string(name: 'TARGET_URL', defaultValue: 'http://vulnerable-app:3000', description: 'Target URL for DAST')
        string(name: 'DOCKER_IMAGE', defaultValue: 'vulnerable-banking-app', description: 'Docker image name')
        booleanParam(name: 'SKIP_DAST', defaultValue: true, description: 'Skip DAST scan')
        booleanParam(name: 'FULL_SCAN', defaultValue: false, description: 'Run full deep scan')
        booleanParam(name: 'SKIP_SONAR', defaultValue: false, description: 'Skip SonarQube scan')
        string(name: 'SONAR_HOST_URL', defaultValue: 'http://sonarqube:9000', description: 'SonarQube server URL')
        string(name: 'SONAR_PROJECT_KEY', defaultValue: 'vulnerable-banking-app', description: 'SonarQube project key')
    }

    stages {

        //=======================================================================
        // STAGE 1: CHECKOUT & INITIALIZATION
        //=======================================================================
        stage('Checkout & Init') {
            steps {
                cleanWs()

                // Copy from workspace (for local demo)
                sh '''
                    cp -r /var/jenkins_home/workspace/vulnerable-app/* . || true
                    mkdir -p ${REPORTS_DIR} ${SBOM_DIR}
                    echo "Pipeline started at $(date)"
                    echo "Build: ${BUILD_NUMBER}"
                '''

                // Verify tools are installed
                sh '''
                    echo "=== Verifying Security Tools ==="
                    gitleaks version
                    trivy version
                    semgrep --version
                    checkov --version
                    grype version
                    syft version
                    echo "=== All tools verified ==="
                '''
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
                                        --verbose 2>&1 | tee ${REPORTS_DIR}/gitleaks.log || true
                                ''',
                                returnStatus: true
                            )

                            // Check for secrets
                            def secretsFound = sh(
                                script: '''
                                    if [ -f ${REPORTS_DIR}/gitleaks-report.json ]; then
                                        cat ${REPORTS_DIR}/gitleaks-report.json | jq '. | length' 2>/dev/null || echo "0"
                                    else
                                        echo "0"
                                    fi
                                ''',
                                returnStdout: true
                            ).trim().toInteger()

                            if (secretsFound > 0) {
                                echo "WARNING: ${secretsFound} potential secrets detected!"
                                // In production, this would block: error("BLOCKED: Secrets detected!")
                            } else {
                                echo "No secrets detected"
                            }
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
                    steps {
                        script {
                            sh '''
                                checkov \
                                    --directory . \
                                    --output json \
                                    --output-file-path ${REPORTS_DIR} \
                                    --soft-fail \
                                    || true
                            '''

                            echo "IaC scan completed - check report for findings"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/results_json.json", allowEmptyArchive: true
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
                                    --exclude node_modules \
                                    --exclude dist \
                                    . || true
                            '''

                            // Count findings
                            def findings = sh(
                                script: '''
                                    if [ -f ${REPORTS_DIR}/semgrep-report.json ]; then
                                        cat ${REPORTS_DIR}/semgrep-report.json | jq '.results | length' 2>/dev/null || echo "0"
                                    else
                                        echo "0"
                                    fi
                                ''',
                                returnStdout: true
                            ).trim()

                            echo "Semgrep found ${findings} potential issues"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/semgrep-report.json", allowEmptyArchive: true
                        }
                    }
                }

                //---------------------------------------------------------------
                // 3.2 SCA - TRIVY FILESYSTEM SCAN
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

                            // Parse results
                            def vulnCount = sh(
                                script: '''
                                    if [ -f ${REPORTS_DIR}/trivy-fs-report.json ]; then
                                        cat ${REPORTS_DIR}/trivy-fs-report.json | jq '[.Results[]?.Vulnerabilities // [] | length] | add // 0' 2>/dev/null || echo "0"
                                    else
                                        echo "0"
                                    fi
                                ''',
                                returnStdout: true
                            ).trim()

                            echo "Found ${vulnCount} dependency vulnerabilities"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/trivy-fs-report.json", allowEmptyArchive: true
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
                                --output spdx-json=${SBOM_DIR}/sbom-spdx.json \
                                || true

                            echo "SBOM generated at $(date)"
                            if [ -f ${SBOM_DIR}/sbom-cyclonedx.json ]; then
                                echo "Packages found: $(cat ${SBOM_DIR}/sbom-cyclonedx.json | jq '.components | length' 2>/dev/null || echo 'unknown')"
                            fi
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

                            echo "License scan completed"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/license-report.json", allowEmptyArchive: true
                        }
                    }
                }

                //---------------------------------------------------------------
                // 3.5 SONARQUBE ANALYSIS
                //---------------------------------------------------------------
                stage('SonarQube Analysis') {
                    when {
                        not { expression { params.SKIP_SONAR } }
                    }
                    steps {
                        script {
                            sh '''
                                echo "Running SonarQube analysis..."

                                # Check if SonarQube is reachable
                                if curl -s -o /dev/null -w "%{http_code}" ${SONAR_HOST_URL}/api/system/status | grep -q "200"; then
                                    echo "SonarQube is available"

                                    # Run sonar-scanner using Docker
                                    docker run --rm \
                                        --network security-pipeline-network \
                                        -v "$(pwd):/usr/src" \
                                        -w /usr/src \
                                        sonarsource/sonar-scanner-cli:latest \
                                        -Dsonar.projectKey=${SONAR_PROJECT_KEY} \
                                        -Dsonar.sources=. \
                                        -Dsonar.host.url=${SONAR_HOST_URL} \
                                        -Dsonar.login=admin \
                                        -Dsonar.password=admin \
                                        -Dsonar.exclusions=node_modules/**,dist/**,coverage/**,security-reports/**,sbom/** \
                                        || echo "SonarQube scan completed with warnings"
                                else
                                    echo "WARNING: SonarQube is not available at ${SONAR_HOST_URL}"
                                    echo "Skipping SonarQube analysis"
                                fi
                            '''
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
                                --label "build.number=${BUILD_NUMBER}" \
                                . || true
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
                                    ${DOCKER_IMAGE}:${DOCKER_TAG} || true
                            '''

                            def criticals = sh(
                                script: '''
                                    if [ -f ${REPORTS_DIR}/trivy-image-report.json ]; then
                                        cat ${REPORTS_DIR}/trivy-image-report.json | jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length' 2>/dev/null || echo "0"
                                    else
                                        echo "0"
                                    fi
                                ''',
                                returnStdout: true
                            ).trim()

                            echo "Container image has ${criticals} critical vulnerabilities"
                        }
                    }
                    post {
                        always {
                            archiveArtifacts artifacts: "${REPORTS_DIR}/trivy-image-report.json", allowEmptyArchive: true
                        }
                    }
                }

                //---------------------------------------------------------------
                // 4.3 CONTAINER IMAGE SCAN (Grype)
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
                                --output cyclonedx-json=${SBOM_DIR}/container-sbom.json \
                                || true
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
        // STAGE 5: DAST (Optional)
        //=======================================================================
        stage('DAST - OWASP ZAP') {
            when {
                not { expression { params.SKIP_DAST } }
            }
            steps {
                script {
                    echo "DAST scanning ${TARGET_URL}..."

                    sh '''
                        docker run --rm \
                            --network security-pipeline-network \
                            -v $(pwd)/${REPORTS_DIR}:/zap/wrk:rw \
                            ghcr.io/zaproxy/zaproxy:stable \
                            zap-baseline.py \
                            -t ${TARGET_URL} \
                            -J zap-report.json \
                            -r zap-report.html \
                            -I \
                            || true
                    '''
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: "${REPORTS_DIR}/zap-*.json", allowEmptyArchive: true
                    archiveArtifacts artifacts: "${REPORTS_DIR}/zap-*.html", allowEmptyArchive: true
                }
            }
        }

        //=======================================================================
        // STAGE 6: CONSOLIDATE REPORTS
        //=======================================================================
        stage('Security Summary') {
            steps {
                script {
                    sh '''
                        echo "=================================="
                        echo "    SECURITY SCAN SUMMARY"
                        echo "=================================="
                        echo ""
                        echo "Build: ${BUILD_NUMBER}"
                        echo "Date: $(date)"
                        echo ""
                        echo "Reports generated:"
                        ls -la ${REPORTS_DIR}/ || true
                        echo ""
                        echo "SBOM artifacts:"
                        ls -la ${SBOM_DIR}/ || true
                        echo ""
                        echo "=================================="
                    '''

                    // Generate summary JSON
                    sh '''
                        cat > ${REPORTS_DIR}/security-summary.json << EOF
{
  "build_number": "${BUILD_NUMBER}",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "scanners": {
    "secrets": "gitleaks",
    "sast": ["semgrep", "sonarqube"],
    "sca": "trivy",
    "iac": "checkov",
    "container": ["trivy", "grype"],
    "sbom": "syft",
    "code_quality": "sonarqube"
  },
  "sonarqube_url": "${SONAR_HOST_URL}/dashboard?id=${SONAR_PROJECT_KEY}",
  "status": "completed"
}
EOF
                    '''
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: "${REPORTS_DIR}/**/*", allowEmptyArchive: true
                }
            }
        }
    }

    //===========================================================================
    // POST ACTIONS
    //===========================================================================
    post {
        always {
            // Cleanup docker image (optional)
            sh '''
                docker rmi ${DOCKER_IMAGE}:${DOCKER_TAG} 2>/dev/null || true
            '''

            echo "Pipeline completed"
        }

        failure {
            echo "Pipeline FAILED - check security scan reports"
        }

        success {
            echo "Pipeline SUCCEEDED - all security scans completed"
        }
    }
}
