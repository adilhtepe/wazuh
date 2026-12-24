# Network sensor for the Wazuh network-audit deployment: Suricata on a GRETAP
# mirror interface, plus wazuh-netaudit-agent shipping eve.json to the manager.
FROM jasonish/suricata:8.0.9

RUN dnf install -y iproute-tc && dnf clean all

COPY configure-suricata.py /usr/local/bin/configure-suricata.py
# The base image declares /etc/suricata a volume, so files changed there would
# be shadowed by the volume of an earlier container. The sensor keeps its
# configuration outside it.
RUN mkdir -p /opt/netaudit && \
    python3 /usr/local/bin/configure-suricata.py /etc/suricata/suricata.yaml /opt/netaudit/suricata.yaml

COPY disable.conf /opt/netaudit/disable.conf
COPY wazuh-netaudit-agent /usr/local/bin/wazuh-netaudit-agent
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh /usr/local/bin/wazuh-netaudit-agent

ENTRYPOINT ["/entrypoint.sh"]
