# reconharness Kali tool image: Kali OSINT tools, run one job per container by reconharness.
# Build: reconharness pull   (or: docker build -t reconharness/kali:latest .)
FROM kalilinux/kali-rolling

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      amass \
      theharvester \
      dnsrecon \
      assetfinder \
      wafw00f \
      whois \
      sublist3r \
      dnstwist \
      whatweb \
      nmap \
      sslscan \
      nikto \
      nuclei \
      ffuf \
      dirb \
      git \
      gitleaks \
      jq \
      python3 \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Active tools (nmap, sslscan, nikto, nuclei, ffuf) only run when a scan is started with active
# scanning switched on. dirb is installed for its small wordlist (/usr/share/dirb/wordlists/common.txt).
# Nuclei templates are baked in so a scan never downloads code at run time; rebuild to refresh them.
RUN nuclei -update-templates -ud /opt/nuclei-templates \
 && test -d /opt/nuclei-templates/http \
 && chmod -R a+rX /opt/nuclei-templates \
 && rm -rf /root/.config/nuclei /root/.cache

# Secret scanning. gitleaks reads the history of the target's own public repositories; websecrets.py
# reads the pages and scripts a site serves. Both hand back redacted results only: the full value of
# a secret never leaves the container. See the gitleaks and websecrets manifests.
COPY websecrets.py /opt/reconharness/websecrets.py
RUN chmod 0555 /opt/reconharness/websecrets.py && gitleaks version && jq --version

# More OSINT and recon tools from the Kali repository. Kept as a layer of its own so that adding a
# tool does not download the nuclei templates again.
#   passive: findomain, cloud-enum, trufflehog
#   light:   fierce, dnsenum, subjack
#   active:  katana
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      findomain \
      cloud-enum \
      trufflehog \
      fierce \
      dnsenum \
      subjack \
      katana \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Third batch.
#   passive: paramspider, s3scanner
#   light:   massdns
#   active:  wpscan, sslyze, lbd, parsero
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wpscan \
      paramspider \
      sslyze \
      s3scanner \
      massdns \
      lbd \
      parsero \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# WPScan's database is baked in, like the nuclei templates, so a scan downloads nothing at run time.
RUN HOME=/opt/wpscan wpscan --update --no-banner >/dev/null \
 && test -f /opt/wpscan/.cache/wpscan/db/metadata.json \
 && chmod -R a+rX /opt/wpscan

# Tools run as an unprivileged user; reconharness adds --read-only, --cap-drop=ALL,
# no-new-privileges and resource limits, mounts /input read-only and /output read-write.
RUN useradd --create-home --uid 10001 recon
USER recon
ENV HOME=/tmp
WORKDIR /tmp
LABEL org.opencontainers.image.title="reconharness-kali" \
      org.opencontainers.image.description="Kali OSINT tools for reconharness"
