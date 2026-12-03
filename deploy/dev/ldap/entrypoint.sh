#!/bin/sh
set -eu
mkdir -p /run/openldap /var/lib/openldap/openldap-data
if [ ! -f /var/lib/openldap/openldap-data/data.mdb ]; then
  cat /seed/*.ldif | slapadd -f /etc/openldap/slapd.conf
fi
# -d 256 keeps slapd in the foreground and logs connections and operations.
exec slapd -d 256 -f /etc/openldap/slapd.conf -h "ldap:/// ldaps:///"
