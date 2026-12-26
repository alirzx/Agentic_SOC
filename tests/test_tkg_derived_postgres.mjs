// Pipe the application query fixture on stdin and pass the PGlite ESM entry point.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const database = process.env.TKG_DERIVED_POSTGRES_URL;
const driver = await import(pathToFileURL(process.argv[2]).href);
const db = database ? new driver.default.Client({ connectionString: database }) : new driver.PGlite();
if (database) await db.connect();
const repo = new URL('../', import.meta.url);
const read = (file) => readFile(new URL(file, repo), 'utf8');
const syncRole = process.argv[3] ?? 'aisoc_tkg_sync';
assert.ok(['aisoc_tkg_sync', 'aisoc_tkg_worker'].includes(syncRole));
const caseIdType = process.env.TKG_TEST_CASE_ID_TYPE ?? 'varchar(200)';
assert.ok(['varchar(200)', 'uuid'].includes(caseIdType));
const id = (value) => `'00000000-0000-0000-0000-${String(value).padStart(12, '0')}'`;
const run = (sql) => database ? db.query(sql) : db.exec(sql);
const query = async (sql, params) => (await db.query(sql, params)).rows;
const scalar = async (sql) => Object.values((await query(sql))[0])[0];
const tenant = id(1);
const binding = id(2);
const connector = id(3);
const caseId = id(4);
const legacyCase = id(5);
const alert = id(6);
const extraAlert = id(7);
const decision = id(8);
const sql = JSON.parse(readFileSync(0, 'utf8'));
const value = (quoted) => quoted.slice(1, -1);

try {
  await run(`
    CREATE ROLE aisoc_app;
    CREATE ROLE ${syncRole};
    CREATE ROLE aisoc_tkg_reconcile;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO aisoc_app;
    CREATE TABLE tenants(id uuid PRIMARY KEY,name text,is_active boolean NOT NULL DEFAULT true);
    CREATE TABLE correlation_observations(tenant_id uuid,observation_key text,alert_ids uuid[]);
    CREATE TABLE connectors(tenant_id uuid,id uuid PRIMARY KEY,
        connector_type text DEFAULT 'splunk',is_enabled boolean NOT NULL DEFAULT true);
    CREATE TABLE aisoc_cases(id uuid PRIMARY KEY,tenant_id uuid,alert_ids uuid[] DEFAULT '{}',
        case_number text,title text,severity text DEFAULT 'high',status text DEFAULT 'new',
        creation_method text DEFAULT 'manual',created_at timestamptz DEFAULT now());
    CREATE TABLE alerts(id uuid PRIMARY KEY,tenant_id uuid,connector_id uuid,connector_type text,
        case_id uuid,title text,llm_payload jsonb,source_event_ids uuid[],raw_event jsonb,rule_id text,rule_name text,
        ocsf_class_uid integer,severity text,event_time timestamptz);
    CREATE TABLE case_alert_scopes(tenant_id uuid,case_id uuid,excluded_alert_ids jsonb);
    CREATE TABLE investigation_runs(id uuid PRIMARY KEY,tenant_id uuid,case_id ${caseIdType});
    CREATE TABLE investigation_events(id uuid PRIMARY KEY,tenant_id uuid,run_id uuid,agent text,kind text,ts timestamptz DEFAULT now(),payload jsonb);
    GRANT SELECT,INSERT,UPDATE,DELETE ON aisoc_cases,alerts,case_alert_scopes,investigation_runs,investigation_events TO aisoc_app;
    INSERT INTO tenants VALUES (${tenant}),(${id(20)});
    INSERT INTO connectors VALUES (${tenant},${connector});
  `);
  for (const migration of ['094_workspace_tkg', '095_tkg_receipt_reconciliation', '098_tkg_derived_knowledge']) {
    await run(await read(`services/api/migrations/${migration}.sql`));
  }
  const provisioning = await read('services/api/scripts/provision_tkg_derived_roles.sql');
  await run(provisioning);
  await run(provisioning);
  if (syncRole === 'aisoc_tkg_worker') {
    await run('CREATE ROLE aisoc_tkg_sync');
    await assert.rejects(run(provisioning), /Select distinct existing TKG delivery roles/);
    await run('ROLLBACK');
    await run("SET aisoc.tkg_sync_role='aisoc_tkg_worker'");
    await run(provisioning);
  }
  await run(`
    INSERT INTO workspace_tkg_bindings
    (id,tenant_id,instance,tkg_tenant,kb_id,source_id,source_system,source_instance,connector_id,enabled)
    VALUES (${binding},${tenant},'fixture','owner',${id(9)},${id(10)},'splunk','fixture',${connector},true);
    SET ROLE aisoc_app;
    BEGIN;
    INSERT INTO aisoc_cases(id,tenant_id,title) VALUES (${caseId},${tenant},'safe fixture');
    INSERT INTO alerts(id,tenant_id,connector_id,connector_type,case_id)
      VALUES (${alert},${tenant},${connector},'splunk',${caseId}),
             (${extraAlert},${tenant},${connector},'splunk',NULL);
    COMMIT;
    RESET ROLE;
  `);
  assert.equal(await scalar('SELECT count(*)::int FROM tkg_knowledge_deliveries'), 0);
  const migration = await read('services/api/migrations/099_tkg_triage_case_id_compatibility.sql');
  await run(migration);
  await run(migration);
  await run(await read('services/api/migrations/100_tkg_source_observation_projection.sql'));
  await run(await read('services/api/migrations/101_tkg_delivery_diagnostics.sql'));
  await run(await read('services/api/migrations/137_tkg_workspace_provisioning.sql'));
  await run(provisioning);
  await run(provisioning);
  // Exercise the new least-privilege grants as the actual sync role.
  await run(`SET ROLE ${syncRole}`);
  assert.equal(await scalar(`SELECT has_column_privilege(current_user,'workspace_tkg_bindings','normalizer_retry_after','UPDATE')`), true);
  assert.equal(await scalar(`SELECT has_column_privilege(current_user,'workspace_tkg_bindings','enabled','UPDATE')`), false);
  assert.equal(await scalar(`SELECT has_column_privilege(current_user,'tkg_alert_deliveries','normalizer_deferrals','UPDATE')`), true);
  assert.equal(await scalar(`SELECT has_column_privilege(current_user,'tkg_knowledge_deliveries','normalizer_deferrals','UPDATE')`), true);
  await run(`UPDATE workspace_tkg_bindings SET normalizer_retry_after=now()+interval '1 minute' WHERE id=${binding}`);
  assert.equal(await scalar(`SELECT normalizer_retry_after IS NOT NULL FROM workspace_tkg_bindings WHERE id=${binding}`), true);
  await run(`UPDATE workspace_tkg_bindings SET normalizer_retry_after=NULL WHERE id=${binding}`);
  await run('RESET ROLE');
  assert.equal(await scalar("SELECT has_column_privilege('aisoc_tkg_reconcile','workspace_tkg_bindings','normalizer_retry_after','UPDATE')"), false);
  assert.equal(await scalar("SELECT has_column_privilege('aisoc_tkg_reconcile','tkg_alert_deliveries','normalizer_deferrals','UPDATE')"), false);
  assert.equal(await scalar('SELECT count(*)::int FROM alerts'), 2);
  assert.equal(await scalar(`SELECT case_id FROM alerts WHERE id=${alert}`), value(caseId));
  await run(`
    UPDATE workspace_tkg_bindings SET auto_ingest=true,derived_knowledge=true;
    SET ROLE aisoc_app;
    BEGIN;
    SELECT set_config('app.current_tenant_id', ${tenant}, true);
    UPDATE aisoc_cases SET status='triaged' WHERE id=${caseId};
    UPDATE aisoc_cases SET status='investigating' WHERE id=${caseId};
    INSERT INTO investigation_runs VALUES (${id(11)},${tenant},${alert});
    INSERT INTO investigation_events(id,tenant_id,run_id,agent,kind,payload) VALUES
      (${decision},${tenant},${id(11)},'auto_triage:deterministic','triage_verdict',
       '{"verdict":"likely_benign","canonical_verdict":"benign","confidence":0,"rationale":"private fixture","model_version":"placeholder"}');
    INSERT INTO investigation_runs VALUES (${id(12)},${tenant},NULL)
      ${caseIdType === 'varchar(200)' ? `,(${id(13)},${tenant},'legacy-case-identifier')` : ''};
    INSERT INTO investigation_events(id,tenant_id,run_id,agent,kind,payload)
      SELECT id,tenant_id,id,'auto_triage:memory','triage_verdict','{"canonical_verdict":"needs_review","confidence":0.4}'
      FROM investigation_runs WHERE id IN (${id(12)},${id(13)});
    COMMIT;
    RESET ROLE;
  `);
  assert.equal(await scalar("SELECT count(*)::int FROM tkg_knowledge_deliveries WHERE record_kind='case_record'"), 1);
  const snapshot = await scalar("SELECT snapshot FROM tkg_knowledge_deliveries WHERE record_kind='triage_decision'");
  const records = await query("SELECT record_kind,record_id,part,snapshot FROM tkg_knowledge_deliveries WHERE record_kind='triage_decision'");
  assert.equal(records.length, 1);
  assert.equal(snapshot.verdict, 'benign');
  assert.equal(snapshot.confidence, 0);
  assert.equal(snapshot.decision_source, 'deterministic');
  assert.equal(snapshot.model_version, undefined);
  assert.equal(snapshot.rationale, undefined);
  const claim = (await read('services/api/app/services/tkg/derived.py')).split('CLAIM = """')[1].split('"""')[0];
  await run(`SET ROLE ${syncRole}`);
  assert.equal((await query(claim)).length, 0);
  await run('RESET ROLE');
  const repair = (workspace, alertId) => `SELECT tkg_repair_derived_alert(${workspace},id,${alertId}) FROM
    tkg_knowledge_deliveries WHERE record_kind='triage_decision'`;
  const reasons = (condition) => `SELECT b.reason FROM tkg_knowledge_deliveries d
      CROSS JOIN LATERAL tkg_derived_delivery_blockers(${tenant},d.id) b WHERE ${condition} ORDER BY b.reason`;
  const triage = "d.record_kind='triage_decision'";
  assert.equal(await scalar(reasons(triage)), 'missing_alert_dependency');
  await run('UPDATE workspace_tkg_bindings SET auto_ingest=false');
  assert.equal(await scalar(reasons(triage)), 'alert_binding_disabled');
  await run('UPDATE workspace_tkg_bindings SET auto_ingest=true');
  await run(`SET ROLE aisoc_app; BEGIN; SELECT set_config('app.current_tenant_id', ${id(20)}, true)`);
  assert.equal((await query(reasons(triage))).length, 0);
  await assert.rejects(query('SELECT snapshot FROM tkg_knowledge_deliveries'), /permission denied/);
  await run('ROLLBACK; RESET ROLE');
  await run(`BEGIN; SELECT set_config('app.current_tenant_id', ${tenant}, true)`);
  assert.equal(await scalar(repair(id(20), alert)), false);
  assert.equal(await scalar(repair(tenant, extraAlert)), false);
  assert.equal(await scalar(repair(tenant, alert)), true);
  assert.equal(await scalar(repair(tenant, alert)), false);
  assert.equal(await scalar(reasons(triage)), 'pending_alert_dependency');
  await run("UPDATE tkg_alert_deliveries SET state='quarantined'");
  assert.equal(await scalar(reasons(triage)), 'terminal_alert_dependency');
  assert.equal(await scalar(repair(tenant, alert)), false);
  await run(`UPDATE tkg_alert_deliveries SET state='bound',receipt_id=${id(12)}; COMMIT;`);
  await run(`SET ROLE ${syncRole}`);
  assert.equal((await query(claim)).length, 1);
  await run('RESET ROLE');
  await run(`
    UPDATE tkg_knowledge_deliveries SET state='quarantined' WHERE record_kind='case_record';
    SET ROLE aisoc_app;
    BEGIN;
    UPDATE aisoc_cases SET status='contained' WHERE id=${caseId};
    COMMIT;
    RESET ROLE;
    SET ROLE ${syncRole};
  `);
  assert.equal((await query(claim))[0].record_kind, 'triage_decision');
  await run('RESET ROLE');
  assert.equal(await scalar(reasons("d.state='not_submitted' AND d.record_kind='case_record'")), 'terminal_predecessor');
  await run(`
    UPDATE tkg_knowledge_deliveries SET state='bound',receipt_id=${id(13)} WHERE state='quarantined';
    SET ROLE aisoc_tkg_reconcile;
  `);
  assert.equal(await scalar('SELECT count(*)::int FROM tkg_knowledge_deliveries'), 1);
  await assert.rejects(query('SELECT payload FROM tkg_knowledge_deliveries'), /permission denied/);
  await assert.rejects(query('SELECT snapshot FROM tkg_alert_deliveries'), /permission denied/);
  await run('RESET ROLE');
  assert.equal((await query(reasons("d.state='not_submitted' AND d.record_kind='case_record'"))).length, 0);
  await run(`
    SET ROLE aisoc_app;
    BEGIN;
    SELECT set_config('app.current_tenant_id', ${tenant}, true);
    UPDATE aisoc_cases SET title='rolled-back fixture' WHERE id=${caseId};
    SET CONSTRAINTS ALL IMMEDIATE;
    ROLLBACK;
    RESET ROLE;
  `);
  assert.equal(await scalar("SELECT count(*)::int FROM tkg_knowledge_deliveries WHERE record_kind='case_record'"), 2);
  await run(`
    SET ROLE aisoc_app;
    BEGIN;
    INSERT INTO aisoc_cases(id,tenant_id,alert_ids,title)
      VALUES (${legacyCase},${tenant},ARRAY[${extraAlert}::uuid],'legacy fixture');
    COMMIT;
    BEGIN;
    DELETE FROM alerts WHERE id=${extraAlert};
    COMMIT;
    RESET ROLE;
  `);
  assert.deepEqual(await scalar(`SELECT required_alert_ids FROM tkg_knowledge_deliveries WHERE record_id=${legacyCase}
      ORDER BY observed_at DESC LIMIT 1`), []);
  await run(`
    SET ROLE aisoc_app;
    BEGIN;
    INSERT INTO alerts(id,tenant_id,connector_id,connector_type,case_id)
      SELECT ('00000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,${tenant},${connector},'splunk',${caseId}
      FROM generate_series(101,164) i;
    COMMIT;
    RESET ROLE;
  `);
  const coverage = `SELECT state FROM tkg_case_delivery_coverage(${tenant},${caseId})`;
  assert.equal(await scalar(coverage), 'pending_revision');
  const latest = `record_id=${caseId} AND binding_id=${binding} AND observed_at=(
    SELECT max(observed_at) FROM tkg_knowledge_deliveries WHERE record_id=${caseId} AND binding_id=${binding})`;
  await run(`UPDATE tkg_knowledge_deliveries SET state='bound',receipt_id=${id(14)} WHERE ${latest} AND part=0`);
  assert.equal(await scalar(coverage), 'partially_bound_revision');
  await run(`UPDATE tkg_knowledge_deliveries SET state='bound',receipt_id=${id(15)} WHERE ${latest} AND part=1`);
  assert.equal(await scalar(coverage), 'complete_bound_revision');
  records.push(...await query(`SELECT record_kind,record_id,part,snapshot FROM tkg_knowledge_deliveries WHERE ${latest} ORDER BY part`));
  await run(`BEGIN; UPDATE tkg_knowledge_deliveries SET revision_id=${id(99)} WHERE ${latest} AND part=1`);
  assert.equal(await scalar(coverage), 'incomplete_parts');
  await run('ROLLBACK');
  await run(`BEGIN; INSERT INTO tkg_knowledge_deliveries
    (tenant_id,binding_id,kb_id,source_id,record_kind,record_id,revision_id,part,part_count,observed_at)
    SELECT tenant_id,binding_id,kb_id,source_id,record_kind,record_id,${id(100)},part,part_count,observed_at
    FROM tkg_knowledge_deliveries WHERE ${latest} AND part=0`);
  assert.equal(await scalar(coverage), 'incomplete_parts');
  await run('ROLLBACK');
  await run(`SET ROLE aisoc_app; BEGIN; SELECT set_config('app.current_tenant_id', ${tenant}, true)`);
  const caseParams = [value(tenant), value(caseId)];
  assert.deepEqual((await query(sql.case, caseParams))[0].case_revision_counts, { complete_bound_revision: 1 });
  assert.deepEqual((await query(sql.alert, [value(tenant), value(alert)]))[0].derived_diagnostics,
    { triage_decision: { not_submitted: 1 } });
  assert.equal((await query(sql.case_seeds, [...caseParams, 3]))[0].owned, true);
  assert.equal((await query(sql.case_revisions, caseParams))[0].state, 'complete_bound_revision');
  assert.equal(Object.values((await query(sql.case_root, [...caseParams, value(binding)]))[0])[0], true);
  assert.equal((await query(sql.case_seeds, [value(id(20)), value(caseId), 3]))[0].owned, false);
  await run('COMMIT; RESET ROLE');
  await run(`UPDATE workspace_tkg_bindings SET derived_knowledge=false WHERE id=${binding}`);
  assert.equal(await scalar(coverage), 'binding_disabled');
  await run(`UPDATE workspace_tkg_bindings SET derived_knowledge=true WHERE id=${binding}`);
  assert.equal(await scalar(coverage), 'revision_before_activation');
  await run(`BEGIN; SET LOCAL ROLE aisoc_app; UPDATE aisoc_cases SET status=status WHERE id=${caseId}; COMMIT;`);
  assert.equal(await scalar(coverage), 'pending_revision');
  await run(`UPDATE tkg_knowledge_deliveries SET state='pending_materialization',receipt_id=${id(24)} WHERE ${latest} AND part=0`);
  await run('SET ROLE aisoc_tkg_reconcile');
  const receipt = (await query(sql.reconcile, [1, 40, []]))[0];
  assert.equal(receipt.record_kind, 'case_record');
  assert.equal(Number(receipt.reconcile_fence), 1);
  await run('RESET ROLE');
  await run(`
    INSERT INTO connectors VALUES (${tenant},${id(16)});
    INSERT INTO workspace_tkg_bindings
      (id,tenant_id,instance,tkg_tenant,kb_id,source_id,source_system,source_instance,
       connector_id,enabled,auto_ingest,derived_knowledge)
    VALUES (${id(17)},${tenant},'fixture','owner',${id(9)},${id(19)},'splunk','other',${id(16)},true,true,true);
    SET ROLE aisoc_app;
    BEGIN;
    INSERT INTO alerts(id,tenant_id,connector_id,connector_type,case_id)
      VALUES (${id(21)},${tenant},${id(16)},'splunk',${caseId});
    COMMIT;
    RESET ROLE;
  `);
  const totalCoverage = await query(coverage);
  assert.equal(totalCoverage.length, 2);
  // Capturing a change in total Case size can revise both existing bindings.
  assert.ok(totalCoverage.every(({ state }) => state === 'pending_revision'));
  await run(`UPDATE tkg_knowledge_deliveries SET state='bound',receipt_id=${id(23)}
    WHERE ${latest} AND part=0`);
  await run(`DELETE FROM tkg_knowledge_deliveries WHERE ${latest} AND part=1`);
  assert.equal(await scalar(`${coverage} WHERE binding_id=${binding}`), 'incomplete_parts');
  await run(`BEGIN; SET LOCAL ROLE aisoc_app;
    UPDATE alerts SET case_id=${legacyCase} WHERE case_id=${caseId} AND connector_id=${connector} AND id<>${alert}; COMMIT;`);
  assert.deepEqual(await scalar(`SELECT required_alert_ids FROM tkg_knowledge_deliveries WHERE ${latest} AND part=1`), []);
  records.push(...await query(`SELECT record_kind,record_id,part,snapshot FROM tkg_knowledge_deliveries WHERE ${latest} AND part=1`));
  assert.equal(await scalar(`SELECT count(*)::int FROM alerts WHERE case_id=${legacyCase}`), 64);
  await run(`DELETE FROM aisoc_cases WHERE id=${caseId}`);
  assert.equal((await query(coverage)).length, 0);

  // Oversize input creates a local sentinel with no receipt. Removing the
  // members lets the next revision progress without skipping accepted work.
  const largeCase = id(30);
  await run(`UPDATE workspace_tkg_bindings SET auto_ingest=false WHERE id=${binding};
    BEGIN; SET LOCAL ROLE aisoc_app;
    WITH inserted AS (
      INSERT INTO alerts(id,tenant_id,connector_id,connector_type)
      SELECT ('00000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,${tenant},${connector},'splunk'
      FROM generate_series(1001,5097) i RETURNING id
    ) INSERT INTO aisoc_cases(id,tenant_id,alert_ids) SELECT ${largeCase},${tenant},array_agg(id) FROM inserted;
    COMMIT;`);
  const largeCoverage = `SELECT state FROM tkg_case_delivery_coverage(${tenant},${largeCase})`;
  assert.equal(await scalar(largeCoverage), 'case_member_limit_exceeded');
  await run(`BEGIN; SET LOCAL ROLE aisoc_app; UPDATE aisoc_cases SET alert_ids='{}' WHERE id=${largeCase}; COMMIT;`);
  assert.equal(await scalar(largeCoverage), 'pending_revision');
  assert.equal((await query(reasons(`d.record_id=${largeCase} AND d.state='not_submitted'`))).length, 0);
  if (process.argv[4]) await writeFile(process.argv[4], JSON.stringify(records));
  console.log(`Derived PostgreSQL assertions passed for ${caseIdType} with ${syncRole} (${database ? 'PostgreSQL' : 'PGlite'}).`);
} finally {
  if (database) await db.end();
  else await db.close();
}
