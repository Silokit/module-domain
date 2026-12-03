-- Domains and domain connections (contracts domain/*, state machines domain and domain-connection;
-- rules domain.connection, domain.rollback; D29 touchpoint). In the Hub: a hostname belongs to one
-- Silo at a time, across all Silos. Never deleted. Migrations only add.
CREATE TABLE silokit_domains (
    domain_id          text        PRIMARY KEY CHECK (domain_id ~ '^dom_[0-9A-HJKMNP-TV-Z]{26}$'),
    silo_id            text        NOT NULL CHECK (silo_id ~ '^SILO-[A-Z0-9]+(-[A-Z0-9]+)*$'),
    hostname           text        NOT NULL CHECK (char_length(hostname) <= 253 AND hostname ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'),
    registrar_adapter  text        NULL,
    status             text        NOT NULL DEFAULT 'pending_verification'
                                   CHECK (status IN ('pending_verification', 'verified', 'failed', 'active', 'released')),
    verification_method text       NOT NULL CHECK (verification_method IN ('dns_txt', 'dns_cname')),
    verification_name  text        NOT NULL,
    verification_value text        NOT NULL,
    tls_status         text        NOT NULL DEFAULT 'none' CHECK (tls_status IN ('none', 'pending', 'issued', 'failed')),
    dns_change_id      text        NULL CHECK (dns_change_id ~ '^chg_[0-9A-HJKMNP-TV-Z]{26}$'),
    failure_reason     text        NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (status <> 'active' OR dns_change_id IS NOT NULL)
);
CREATE UNIQUE INDEX silokit_domains_live_hostname ON silokit_domains (hostname) WHERE status <> 'released';
CREATE INDEX silokit_domains_silo ON silokit_domains (silo_id);

CREATE FUNCTION silokit_domains_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'domains are never deleted; release them' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending_verification' OR NEW.tls_status <> 'none' THEN
            RAISE EXCEPTION 'a domain starts pending verification' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.domain_id, NEW.silo_id, NEW.hostname, NEW.verification_method, NEW.verification_name, NEW.verification_value, NEW.created_at)
        IS DISTINCT FROM (OLD.domain_id, OLD.silo_id, OLD.hostname, OLD.verification_method, OLD.verification_name, OLD.verification_value, OLD.created_at) THEN
        RAISE EXCEPTION 'a domain keeps its identity, Silo, hostname and verification record' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status = 'released' THEN
        RAISE EXCEPTION 'a released domain never changes' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status <> OLD.status AND (OLD.status, NEW.status) NOT IN (
        ('pending_verification', 'verified'), ('pending_verification', 'failed'), ('failed', 'pending_verification'),
        ('verified', 'active'), ('verified', 'released'), ('active', 'released'), ('failed', 'released')) THEN
        RAISE EXCEPTION 'domain % -> % is not a contract transition', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status = 'released' AND EXISTS (SELECT 1 FROM silokit_domain_connections c WHERE c.domain_id = NEW.domain_id AND c.status <> 'disconnected') THEN
        RAISE EXCEPTION 'a domain with a live connection is not released' USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;

CREATE TABLE silokit_domain_connections (
    connection_id          text        PRIMARY KEY CHECK (connection_id ~ '^dcn_[0-9A-HJKMNP-TV-Z]{26}$'),
    domain_id              text        NOT NULL REFERENCES silokit_domains (domain_id),
    silo_id                text        NOT NULL,
    hostname               text        NOT NULL,
    environment            text        NOT NULL CHECK (environment IN ('development', 'staging', 'production')),
    deployment_id          text        NOT NULL CHECK (deployment_id ~ '^dpl_[0-9A-HJKMNP-TV-Z]{26}$'),
    previous_deployment_id text        NULL CHECK (previous_deployment_id ~ '^dpl_[0-9A-HJKMNP-TV-Z]{26}$'),
    change_id              text        NOT NULL CHECK (change_id ~ '^chg_[0-9A-HJKMNP-TV-Z]{26}$'),
    status                 text        NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'pointing', 'connected', 'failed', 'disconnected')),
    tls_status             text        NOT NULL DEFAULT 'none' CHECK (tls_status IN ('none', 'pending', 'issued', 'failed')),
    failure_reason         text        NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT silokit_domain_connections_connected_needs_tls CHECK (status <> 'connected' OR tls_status = 'issued')
);
-- rule domain.connection: at most one non-terminal connection per hostname and environment.
CREATE UNIQUE INDEX silokit_domain_connections_live ON silokit_domain_connections (hostname, environment) WHERE status <> 'disconnected';
CREATE INDEX silokit_domain_connections_deployment ON silokit_domain_connections (deployment_id) WHERE status <> 'disconnected';

CREATE FUNCTION silokit_domain_connections_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d silokit_domains%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'domain connections are never deleted; disconnect them' USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO d FROM silokit_domains WHERE domain_id = NEW.domain_id;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'requested' OR NEW.silo_id <> d.silo_id OR NEW.hostname <> d.hostname THEN
            RAISE EXCEPTION 'a connection starts requested, in its domain''s Silo, for its hostname' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.connection_id, NEW.domain_id, NEW.silo_id, NEW.hostname, NEW.environment, NEW.created_at)
        IS DISTINCT FROM (OLD.connection_id, OLD.domain_id, OLD.silo_id, OLD.hostname, OLD.environment, OLD.created_at) THEN
        RAISE EXCEPTION 'a connection keeps its domain, Silo, hostname and environment' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status = 'disconnected' THEN
        RAISE EXCEPTION 'a disconnected connection never changes' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status <> OLD.status AND (OLD.status, NEW.status) NOT IN (
        ('requested', 'pointing'), ('requested', 'failed'), ('pointing', 'connected'), ('pointing', 'failed'),
        ('connected', 'pointing'), ('failed', 'requested'), ('connected', 'disconnected'), ('failed', 'disconnected')) THEN
        RAISE EXCEPTION 'domain connection % -> % is not a contract transition', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status = 'requested' AND NEW.status = 'pointing' AND d.status <> 'active' THEN
        RAISE EXCEPTION 'only an active domain is pointed at a deployment' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.deployment_id <> OLD.deployment_id AND NOT (OLD.status = 'connected' AND NEW.status = 'pointing'
            AND NEW.previous_deployment_id = OLD.deployment_id AND NEW.change_id <> OLD.change_id) THEN
        RAISE EXCEPTION 'a connection changes deployment only by a repoint under a new approved change, keeping the previous one' USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;

CREATE TRIGGER silokit_domains_guard BEFORE INSERT OR UPDATE OR DELETE ON silokit_domains
    FOR EACH ROW EXECUTE FUNCTION silokit_domains_guard();
CREATE TRIGGER silokit_domain_connections_guard BEFORE INSERT OR UPDATE OR DELETE ON silokit_domain_connections
    FOR EACH ROW EXECUTE FUNCTION silokit_domain_connections_guard();
CREATE FUNCTION silokit_domains_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'domain records are never truncated' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER silokit_domains_no_truncate BEFORE TRUNCATE ON silokit_domains FOR EACH STATEMENT EXECUTE FUNCTION silokit_domains_no_truncate();
CREATE TRIGGER silokit_domain_connections_no_truncate BEFORE TRUNCATE ON silokit_domain_connections FOR EACH STATEMENT EXECUTE FUNCTION silokit_domains_no_truncate();
