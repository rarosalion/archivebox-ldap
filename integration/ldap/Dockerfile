# A test LDAP server that behaves like the Authentik LDAP outpost.
FROM debian:13.2-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
    && rm -rf /var/lib/apt/lists/*
COPY slapd.conf group.schema data.ldif /etc/ldap-test/
RUN mkdir /var/lib/ldap-test && slapadd -f /etc/ldap-test/slapd.conf -l /etc/ldap-test/data.ldif
EXPOSE 389
CMD ["slapd", "-f", "/etc/ldap-test/slapd.conf", "-h", "ldap://0.0.0.0:389", "-d", "0"]
