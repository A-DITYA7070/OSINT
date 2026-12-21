# osint-mcp (https://pypi.org/project/osint-mcp/, MIT) as an external MCP server for reconharness.
# Third-party code: it runs in this container, never on the host. Built on the reconharness Kali
# image, so the binaries its tools call (subfinder, amass, theHarvester, dnsrecon, nmap, whois, dig,
# trufflehog, gitleaks) are the ones already in that image; subfinder, sherlock, holehe and maigret
# are added here. Nothing is installed at run time: the package's installer is never called, and the
# unprivileged user cannot install anything. phoneinfoga is not included.
#
# Build (after `reconharness pull` has built reconharness/kali:latest):
#   docker build -t reconharness/osint-mcp:latest .
# Use: see "External MCP servers" in the README.
FROM reconharness/kali:latest

USER root
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv dnsutils subfinder sherlock \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Pinned: a new release is a new review. Change the version here on purpose, then rebuild.
ARG OSINT_MCP_VERSION=0.1.1
# osint-mcp 0.1.1 is written for the 1.x MCP library (mcp.server.fastmcp); 2.x removed that module.
RUN python3 -m venv /opt/osint-mcp \
 && /opt/osint-mcp/bin/pip install --no-cache-dir "osint-mcp==${OSINT_MCP_VERSION}" "mcp<2" holehe maigret \
 && /opt/osint-mcp/bin/osint-mcp --version \
 && /opt/osint-mcp/bin/python -c "import osint_mcp.server"

# Our entry point: the package's tools, served with their real parameter schemas (see serve.py).
COPY serve.py /opt/reconharness/osint_serve.py
RUN chmod 0555 /opt/reconharness/osint_serve.py

USER recon
ENV HOME=/tmp
WORKDIR /tmp
ENTRYPOINT ["/opt/osint-mcp/bin/python", "/opt/reconharness/osint_serve.py"]
