FROM alpine:3.20
# Builder host uses iptables-legacy; use the same backend so rules land in the live tables.
RUN apk add --no-cache iptables iptables-legacy && \
    ln -sf /sbin/iptables-legacy /sbin/iptables
COPY clad-enforce /usr/local/bin/clad-enforce
CMD ["sh", "-c", "clad-enforce init && trap 'clad-enforce cleanup; exit 0' TERM INT && while :; do sleep 1; done"]
