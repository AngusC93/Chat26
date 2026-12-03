# Development directory server: OpenLDAP 2.6 on OpenSSL 3 (TLS 1.3).
FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients
COPY slapd.conf /etc/openldap/slapd.conf
COPY 00-base.ldif 50-seed.ldif /seed/
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 389 636
ENTRYPOINT ["/entrypoint.sh"]
