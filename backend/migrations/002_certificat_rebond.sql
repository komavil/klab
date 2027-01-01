-- klab — certificat RDP du rebond, propre à chaque lab déployé
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- empreintes SHA-256 en hexadécimal minuscule ; NULL = rebond jamais contacté depuis le déploiement
ALTER TABLE lab_session ADD COLUMN IF NOT EXISTS rebond_cert text;              -- empreinte retenue
ALTER TABLE lab_session ADD COLUMN IF NOT EXISTS rebond_cert_refuse text;       -- autre empreinte présentée, refusée
ALTER TABLE lab_session ADD COLUMN IF NOT EXISTS rebond_cert_refuse_le timestamptz;

-- Audit : qui a approuvé quelle empreinte
CREATE TABLE IF NOT EXISTS rebond_cert_audit (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    le          timestamptz NOT NULL DEFAULT now(),
    auteur      text        NOT NULL,
    session_id  uuid        NOT NULL,
    user_upn    text        NOT NULL,
    lab_id      text        NOT NULL,
    rebond_ip   inet,
    ancienne    text,
    nouvelle    text        NOT NULL
);
