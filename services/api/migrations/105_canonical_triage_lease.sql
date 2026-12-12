BEGIN;
-- These fields are operational metadata. The committed ledger remains
-- authoritative for completed verdicts, including those from older workers.
ALTER TABLE alerts
    ADD COLUMN triage_lease_owner uuid,
    ADD COLUMN triage_lease_until timestamptz,
    ADD COLUMN triage_ambiguous_reclaims integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT triage_lease_pair CHECK (
        (triage_lease_owner IS NULL) = (triage_lease_until IS NULL)
    );
COMMIT;
