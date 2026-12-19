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
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Active tools (nmap, sslscan, nikto, nuclei, ffuf) only run when a scan is started with active
# scanning switched on. dirb is installed for its small wordlist (/usr/share/dirb/wordlists/common.txt).
# Nuclei templates are baked in so a scan never downloads code at run time; rebuild to refresh them.
RUN nuclei -update-templates -ud /opt/nuclei-templates \
 && test -d /opt/nuclei-templates/http \
 && chmod -R a+rX /opt/nuclei-templates \
 && rm -rf /root/.config/nuclei /root/.cache

# Tools run as an unprivileged user; reconharness adds --read-only, --cap-drop=ALL,
# no-new-privileges and resource limits, mounts /input read-only and /output read-write.
RUN useradd --create-home --uid 10001 recon
USER recon
ENV HOME=/tmp
WORKDIR /tmp
LABEL org.opencontainers.image.title="reconharness-kali" \
      org.opencontainers.image.description="Kali OSINT tools for reconharness"
