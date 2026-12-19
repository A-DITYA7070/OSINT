# reconharness egress guard: owns the network namespace a tool container runs in and locks its
# outbound traffic down with iptables before the tool starts. The tool joins this namespace with
# --network container:<guard> and has no capabilities, so it cannot change the rules.
# Build: reconharness pull   (or: docker build -t reconharness/egress:latest .)
FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables iproute2-minimal
COPY egress.sh /egress.sh
RUN chmod 0555 /egress.sh
LABEL org.opencontainers.image.title="reconharness-egress" \
      org.opencontainers.image.description="Per-job egress firewall for reconharness tool containers"
ENTRYPOINT []
CMD ["sleep", "3600"]
