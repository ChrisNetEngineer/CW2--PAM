# Local development image for the PAM PostgreSQL container.
# Runtime settings such as ports, volumes, and secret mounts belong in compose.yaml.
FROM postgres:16

LABEL org.opencontainers.image.title="pam-database" \
      org.opencontainers.image.description="PostgreSQL database for the PAM development environment"

COPY migrations /opt/pam/migrations
COPY scripts/migrate.sh /opt/pam/migrate.sh
COPY scripts/entrypoint.sh /usr/local/bin/pam-entrypoint.sh

RUN sed -i 's/\r$//' /opt/pam/migrate.sh /usr/local/bin/pam-entrypoint.sh \
  && chmod 0755 /opt/pam/migrate.sh /usr/local/bin/pam-entrypoint.sh

ENTRYPOINT ["pam-entrypoint.sh"]
CMD ["postgres"]
