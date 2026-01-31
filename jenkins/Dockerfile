FROM jenkins/jenkins:lts-jdk17

# Switch to root to install tools
USER root

# Install base dependencies
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    unzip \
    jq \
    python3 \
    python3-pip \
    python3-venv \
    apt-transport-https \
    ca-certificates \
    gnupg \
    lsb-release \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI
RUN curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/debian $(lsb_release -cs) stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y docker-ce-cli docker-compose-plugin \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js (for some tools and app builds)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# Tool versions
ENV GITLEAKS_VERSION=8.18.0
ENV TRIVY_VERSION=0.49.0
ENV GRYPE_VERSION=0.74.0
ENV SYFT_VERSION=0.100.0

# Install Gitleaks
RUN wget -qO- "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | \
    tar xz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks

# Install Trivy
RUN wget -qO- "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" | \
    tar xz -C /usr/local/bin trivy \
    && chmod +x /usr/local/bin/trivy

# Install Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Install Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Install TFSec
RUN curl -sSLo /usr/local/bin/tfsec https://github.com/aquasecurity/tfsec/releases/latest/download/tfsec-linux-amd64 \
    && chmod +x /usr/local/bin/tfsec

# Create virtual environment for Python tools
RUN python3 -m venv /opt/security-tools

# Install Python-based tools (Semgrep, Checkov)
RUN /opt/security-tools/bin/pip install --no-cache-dir \
    semgrep \
    checkov

# Add Python tools to PATH
ENV PATH="/opt/security-tools/bin:${PATH}"

# Install OWASP Dependency-Check
ENV DC_VERSION=9.0.9
RUN wget -qO /tmp/dc.zip "https://github.com/jeremylong/DependencyCheck/releases/download/v${DC_VERSION}/dependency-check-${DC_VERSION}-release.zip" \
    && unzip -q /tmp/dc.zip -d /opt/ \
    && ln -sf /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check \
    && chmod +x /opt/dependency-check/bin/dependency-check.sh \
    && rm /tmp/dc.zip

# Add jenkins user to docker group
RUN groupadd -f docker && usermod -aG docker jenkins

# Copy Jenkins configuration
COPY plugins.txt /usr/share/jenkins/ref/plugins.txt
COPY casc.yaml /var/jenkins_home/casc.yaml

# Install Jenkins plugins
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt

# Verify installations
RUN echo "Verifying tool installations..." \
    && gitleaks version \
    && trivy version \
    && semgrep --version \
    && checkov --version \
    && tfsec --version \
    && grype version \
    && syft version \
    && echo "All tools installed successfully!"

# Switch back to jenkins user
USER jenkins

# Expose ports
EXPOSE 8080 50000
