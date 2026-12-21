FROM pgjwt:ci

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        git \
        libdbd-pg-perl \
        libtap-parser-sourcehandler-pgtap-perl \
        postgresql-server-dev-${PG_MAJOR} \
    && git clone --depth 1 https://github.com/theory/pgtap.git /tmp/pgtap \
    && make -C /tmp/pgtap install \
    && git clone --depth 1 https://github.com/okbob/plpgsql_check.git /tmp/plpgsql_check \
    && make -C /tmp/plpgsql_check install \
    && rm -rf /tmp/pgtap /tmp/plpgsql_check \
    && apt-get purge -y build-essential git postgresql-server-dev-${PG_MAJOR} \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
