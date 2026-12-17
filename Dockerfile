FROM archivebox/archivebox:0.9.77

LABEL org.opencontainers.image.source="https://github.com/rarosalion/archivebox-ldap" \
      org.opencontainers.image.description="ArchiveBox with LDAP login and group-based admin and user roles."

# python-ldap has no wheels, so build it against the OpenLDAP headers and keep only the runtime libraries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential python3-dev libldap2-dev libsasl2-dev libssl-dev libldap2 libsasl2-2 \
    && uv pip install --python /venv/bin/python "python-ldap>=3.4.3" "django-auth-ldap>=4.1.0" \
    && apt-get purge -y build-essential python3-dev libldap2-dev libsasl2-dev libssl-dev \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

COPY ldap_groups.py /tmp/ldap_groups.py

# Install the group settings module and hook it into the end of ArchiveBox's Django settings.
RUN CORE_DIR="$(/venv/bin/python -c 'import importlib.util, os; print(os.path.dirname(importlib.util.find_spec("archivebox").origin))')/core" \
    && mv /tmp/ldap_groups.py "$CORE_DIR/ldap_groups.py" \
    && printf '\n# LDAP group access control.\nfrom archivebox.core import ldap_groups\n\nldap_groups.configure(globals())\n' >> "$CORE_DIR/settings.py"
