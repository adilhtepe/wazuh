# wazuh-docker overlay

Only the files that differ from [wazuh-docker](https://github.com/wazuh/wazuh-docker)
v5.0.0 are kept here. To rebuild the deployment directory, clone wazuh-docker
v5.0.0 into this directory's place and copy these files over it:

- `single-node/docker-compose.yml`: container names `netaudit-*`, dashboard on port 5601.
- `single-node/config.yml`: certificate names for this host.
- `single-node/.env`: indexer heap size.
- `build-docker-images/wazuh-manager/Dockerfile.local`: manager image from a locally built RPM.

Certificates and credentials (`single-node/config/`) are generated on the host and are not in the repository.
