# Vulnerable Banking App Dockerfile
# Contains intentional security issues for Checkov/Trivy to detect

# VULN: Using latest tag instead of pinned version (CKV_DOCKER_7)
FROM node:20

# VULN: Running as root user (CKV_DOCKER_3)
# No USER instruction to switch to non-root

# VULN: No HEALTHCHECK defined (CKV_DOCKER_2)

WORKDIR /app

# VULN: Copying all files including potential secrets
COPY . .

# VULN: Using npm install instead of npm ci for reproducible builds
RUN npm install

# Build TypeScript
RUN npm run build

# VULN: Exposing unnecessary ports is not great practice
EXPOSE 3000 9229

# VULN: Using ADD instead of COPY for remote URLs would be bad
# (keeping COPY here but noting the antipattern)

# VULN: Setting dangerous environment variables
ENV NODE_ENV=development
ENV DEBUG=*

# VULN: No read-only root filesystem
# VULN: No memory limits defined

# Start application
CMD ["node", "dist/index.js"]
