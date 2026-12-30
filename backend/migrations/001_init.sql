-- klab — schéma initial
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()

-- Statuts d'une session de lab
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'lab_status') THEN
        CREATE TYPE lab_status AS ENUM (
            'queued', 'deploying', 'ready', 'running',
            'destroying', 'destroyed', 'error'
        );
    END IF;
END$$;

-- Table principale : une ligne par session de lab
CREATE TABLE IF NOT EXISTS lab_session (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_upn          text        NOT NULL,          -- identité AD (via Keycloak)
    user_is_admin     boolean     NOT NULL DEFAULT false,
    lab_id            text        NOT NULL,          -- nom du template VCD (catalogue-lab_*)
    lab_title         text        NOT NULL DEFAULT '',
    vapp_id           text,                          -- id (urn) de la vApp instanciée
    vapp_name         text,
    vapp_href         text,                          -- lien API VCD
    rebond_ip         inet,                          -- IP du rebond, RELUE depuis VCD et PERSISTÉE
    rebond_user       text,
    rebond_pwd_ref    text,                          -- référence au secret (env), jamais le mot de passe
    guac_connection_id text,                         -- pour la reconnexion
    status            lab_status  NOT NULL DEFAULT 'queued',
    progress          int         NOT NULL DEFAULT 0,       -- 0..100
    step              text        NOT NULL DEFAULT '',      -- étape courante (libellé)
    error             text,                                 -- message d'erreur brut
    lease_end         timestamptz,                          -- échéance VCD (fin du lab)
    created_at        timestamptz NOT NULL DEFAULT now(),
    ready_at          timestamptz,
    destroyed_at      timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lab_session_user   ON lab_session(user_upn);
CREATE INDEX IF NOT EXISTS idx_lab_session_status ON lab_session(status);
CREATE INDEX IF NOT EXISTS idx_lab_session_created ON lab_session(created_at);

-- Contrainte « 1 lab actif par utilisateur » : index unique PARTIEL sur les
-- statuts actifs, UNIQUEMENT pour les non-admins (les admins sont exemptés).
-- Un statut actif = queued | deploying | ready | running.
CREATE UNIQUE INDEX IF NOT EXISTS uq_one_active_lab_per_user
    ON lab_session(user_upn)
    WHERE status IN ('queued', 'deploying', 'ready', 'running')
      AND user_is_admin = false;

-- Accès aux machines d'une session (alimente la section « Accès aux machines »)
CREATE TABLE IF NOT EXISTS vm_access (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id     uuid NOT NULL REFERENCES lab_session(id) ON DELETE CASCADE,
    vm_role        text NOT NULL,                 -- rebond, dc1, prism-central, firewall…
    vm_name        text NOT NULL,
    ip             inet,
    access_user    text,
    access_pwd_enc text,                           -- mot de passe CHIFFRÉ (Fernet) au repos
    access_proto   text,                           -- RDP | SSH | HTTPS | console
    sort_order     int  NOT NULL DEFAULT 100,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vm_access_session ON vm_access(session_id);
