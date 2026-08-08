SELECT ENTRY_ID,   
                    EVENT_TIMESTAMP,
                    DBUSERNAME,
                    USERHOST,
                    OS_USERNAME,
                    TERMINAL,
                    CLIENT_PROGRAM_NAME,
                    CLIENT_IDENTIFIER,
                    DBPROXY_USERNAME,
                    GLOBAL_USERID,
                    AUTHENTICATION_TYPE,
                    ACTION_NAME,
                    OBJECT_SCHEMA,
                    OBJECT_NAME,
                    SQL_TEXT,
                    SQL_BINDS,
                    RETURN_CODE,
                    UNIFIED_AUDIT_POLICIES,
                    FGA_POLICY_NAME,
                    SESSIONID,
                    SCN,
                    SYSTEM_PRIVILEGE_USED,
                    SYSTEM_PRIVILEGE,
                    OBJECT_PRIVILEGES,
                    AUDIT_TYPE,
                    STATEMENT_ID,
                    NEW_SCHEMA,
                    NEW_NAME,
                    TARGET_USER,
                    ADDITIONAL_INFO,
                    CURRENT_USER
                FROM UNIFIED_AUDIT_TRAIL
                WHERE 1=1 

            --     AND EVENT_TIMESTAMP BETWEEN SYSTIMESTAMP - INTERVAL '30' minute AND SYSTIMESTAMP
                AND DBUSERNAME = 'APPUSER'
                AND ACTION_NAME IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
                ORDER BY ENTRY_ID ASC
                FETCH FIRST 500 ROWS ONLY;


SELECT MAX(ENTRY_ID) AS MAX_ENTRY_ID
FROM UNIFIED_AUDIT_TRAIL;


SELECT POLICY_NAME,ENABLED_OPTION , SUCCESS, FAILURE
FROM AUDIT_UNIFIED_ENABLED_POLICIES
WHERE POLICY_NAME LIKE 'DBGUARD%';

DESC AUDIT_UNIFIED_ENABLED_POLICIES;

SELECT ENTRY_ID, ACTION_NAME, OBJECT_NAME, DBUSERNAME, EVENT_TIMESTAMP
FROM UNIFIED_AUDIT_TRAIL
WHERE ENTRY_ID > 542416
ORDER BY ENTRY_ID ASC;

SELECT MAX(ENTRY_ID) AS MAX_ENTRY_ID
FROM UNIFIED_AUDIT_TRAIL;

SQL> SELECT MAX(ENTRY_ID) AS MAX_ENTRY_ID
FROM UNIFIED_AUDIT_TRAIL;  2  

MAX_ENTRY_ID
------------
      542416

SQL> 



SELECT pid, pname, tracefile 
FROM v$process 
WHERE pname = 'UADW';




SELECT policy_name,
       enabled_option,
       entity_name,
       success,
       failure
FROM audit_unified_enabled_policies
ORDER BY policy_name;


SELECT policy_name,
       audit_option,
       audit_option_type
FROM audit_unified_policies
WHERE policy_name = 'DBGUARD_SESSION_POLICY';


SELECT event_timestamp,
       dbusername,
       action_name,
       return_code,
       unified_audit_policies
FROM unified_audit_trail
WHERE action_name IN ('LOGON','LOGOFF')
AND DBUSERNAME = 'APPUSER'
ORDER BY event_timestamp DESC
FETCH FIRST 25 ROWS ONLY;


SELECT DISTINCT ACTION_NAME
FROM UNIFIED_AUDIT_TRAIL
WHERE ACTION_NAME LIKE '%LOG%';


SELECT MIN(entry_id),
       MAX(entry_id),
       COUNT(*)
FROM unified_audit_trail;


SELECT entry_id,
       event_timestamp,
       action_name
FROM unified_audit_trail
ORDER BY event_timestamp DESC
FETCH FIRST 20 ROWS ONLY;



SELECT event_timestamp,
       COUNT(*)
FROM unified_audit_trail
GROUP BY event_timestamp
HAVING COUNT(*) > 1
ORDER BY COUNT(*) DESC;


SELECT
    event_timestamp,
    scn,
    action_name,
    dbusername
FROM unified_audit_trail
WHERE event_timestamp =
TIMESTAMP '2026-06-04 10:30:39.354342';






SELECT
                    ENTRY_ID,
                    EVENT_TIMESTAMP,
                    DBUSERNAME,
                    USERHOST,
                    OS_USERNAME,
                    TERMINAL,
                    CLIENT_PROGRAM_NAME,
                    CLIENT_IDENTIFIER,
                    DBPROXY_USERNAME,
                    GLOBAL_USERID,
                    AUTHENTICATION_TYPE,
                    ACTION_NAME,
                    OBJECT_SCHEMA,
                    OBJECT_NAME,
                    SQL_TEXT,
                    SQL_BINDS,
                    RETURN_CODE,
                    UNIFIED_AUDIT_POLICIES,
                    FGA_POLICY_NAME,
                    SESSIONID,
                    SCN,
                    SYSTEM_PRIVILEGE_USED,
                    SYSTEM_PRIVILEGE,
                    OBJECT_PRIVILEGES,
                    AUDIT_TYPE,
                    STATEMENT_ID,
                    NEW_SCHEMA,
                    NEW_NAME,
                    TARGET_USER,
                    ADDITIONAL_INFO,
                    CURRENT_USER
                FROM UNIFIED_AUDIT_TRAIL
                WHERE 1=1
            -- AND EVENT_TIMESTAMP <= :now
            AND DBUSERNAME NOT IN ('DBGUARD_AUDIT', 'C##DBGUARD', 'DB_GUARD', 'AUDSYS', 'DBGUARD_ADMIN')
            AND OBJECT_NAME NOT IN ('DBMS_LOCK_ALLOCATED')
            AND NOT (
                DBUSERNAME IN ('SYS', 'SYSTEM')
                AND ACTION_NAME IN ('SELECT', 'EXECUTE', 'ALTER SESSION', 'COMMIT')
            )
            AND NOT (
                DBUSERNAME = 'SYS'
                AND ACTION_NAME = 'GRANT'
                AND (OBJECT_NAME LIKE 'V_$%' OR OBJECT_NAME LIKE 'ORA_TEMP%')
            )
            AND ACTION_NAME IN (
                'SELECT'
            )
            ORDER BY EVENT_TIMESTAMP DESC
            FETCH FIRST 100 ROWS ONLY;

SELECT SYSTIMESTAMP FROM DUAL;

DESC UNIFIED_AUDIT_TRAIL;


SELECT policy_name,
       enabled_option,
       entity_name,
       success,
       failure
FROM audit_unified_enabled_policies
ORDER BY policy_name;



'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'SELECT',
                'LOGON', 'LOGOFF',
                'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE', 'TRUNCATE TABLE',
                'CREATE INDEX', 'DROP INDEX',
                'CREATE VIEW', 'DROP VIEW',
                'CREATE PROCEDURE', 'DROP PROCEDURE', 'ALTER PROCEDURE',
                'CREATE FUNCTION', 'DROP FUNCTION',
                'CREATE TRIGGER', 'DROP TRIGGER', 'ALTER TRIGGER',
                'CREATE SEQUENCE', 'DROP SEQUENCE',
                'CREATE SYNONYM', 'DROP SYNONYM',
                'CREATE DATABASE LINK', 'DROP DATABASE LINK',
                'CREATE USER', 'DROP USER', 'ALTER USER',
                'CREATE ROLE', 'DROP ROLE', 'ALTER ROLE',
                'GRANT', 'REVOKE',
                'ALTER SYSTEM', 'ALTER DATABASE',
                'AUDIT', 'NOAUDIT',
                'CREATE MATERIALIZED VIEW', 'DROP MATERIALIZED VIEW'


SELECT policy_name,
       audit_option,
       audit_option_type
FROM audit_unified_policies
WHERE policy_name = 'DBGUARD_DDL_POLICY'
ORDER BY audit_option;



SELECT policy_name,
       audit_option,
       audit_option_type
FROM audit_unified_policies
WHERE policy_name LIKE 'DBGUARD%'
ORDER BY policy_name, audit_option;

CREATE AUDIT POLICY DBGUARD_SELECT_POLICY
  ACTIONS SELECT;

SELECT policy_name,
       audit_option
FROM audit_unified_policies
WHERE policy_name = 'DBGUARD_SELECT_POLICY';




SELECT
                    ENTRY_ID,
                    EVENT_TIMESTAMP,
                    DBUSERNAME,
                    USERHOST,
                    OS_USERNAME,
                    TERMINAL,
                    CLIENT_PROGRAM_NAME,
                    CLIENT_IDENTIFIER,
                    DBPROXY_USERNAME,
                    GLOBAL_USERID,
                    AUTHENTICATION_TYPE,
                    ACTION_NAME,
                    OBJECT_SCHEMA,
                    OBJECT_NAME,
                    SQL_TEXT,
                    SQL_BINDS,
                    RETURN_CODE,
                    UNIFIED_AUDIT_POLICIES,
                    FGA_POLICY_NAME,
                    SESSIONID,
                    SCN,
                    SYSTEM_PRIVILEGE_USED,
                    SYSTEM_PRIVILEGE,
                    OBJECT_PRIVILEGES,
                    AUDIT_TYPE,
                    STATEMENT_ID,
                    NEW_SCHEMA,
                    NEW_NAME,
                    TARGET_USER,
                    ADDITIONAL_INFO,
                    CURRENT_USER
                FROM UNIFIED_AUDIT_TRAIL
                WHERE 1=1
                --   AND EVENT_TIMESTAMP > :lastPollTime
            -- AND EVENT_TIMESTAMP <= :now
            AND DBUSERNAME NOT IN ('DBGUARD_AUDIT', 'C##DBGUARD', 'DB_GUARD', 'AUDSYS', 'SYS', 'SYSTEM', 'DBGUARD_ADMIN')
            AND NOT (
                DBUSERNAME IN ('SYS', 'SYSTEM')
                AND ACTION_NAME IN ('SELECT', 'EXECUTE', 'ALTER SESSION', 'COMMIT')
            )
            AND NOT (
                DBUSERNAME = 'SYS'
                AND ACTION_NAME = 'GRANT'
                AND (OBJECT_NAME LIKE 'V_$%' OR OBJECT_NAME LIKE 'ORA_TEMP%')
            )
            AND ACTION_NAME IN (
                'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'SELECT', 
                'LOGON', 'LOGOFF',
                'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE', 'TRUNCATE TABLE',
                'CREATE INDEX', 'DROP INDEX',
                'CREATE VIEW', 'DROP VIEW',
                'CREATE PROCEDURE', 'DROP PROCEDURE', 'ALTER PROCEDURE',
                'CREATE FUNCTION', 'DROP FUNCTION',
                'CREATE TRIGGER', 'DROP TRIGGER', 'ALTER TRIGGER',
                'CREATE SEQUENCE', 'DROP SEQUENCE',
                'CREATE SYNONYM', 'DROP SYNONYM',
                'CREATE DATABASE LINK', 'DROP DATABASE LINK',
                'CREATE USER', 'DROP USER', 'ALTER USER',
                'CREATE ROLE', 'DROP ROLE', 'ALTER ROLE',
                'GRANT', 'REVOKE',
                'ALTER SYSTEM', 'ALTER DATABASE',
                'AUDIT', 'NOAUDIT',
                'CREATE MATERIALIZED VIEW', 'DROP MATERIALIZED VIEW'
            )
            ORDER BY EVENT_TIMESTAMP desc
            FETCH FIRST 50 ROWS ONLY;


SELECT ENTRY_ID, EVENT_TIMESTAMP, DBUSERNAME, ACTION_NAME, RETURN_CODE, USERHOST
FROM UNIFIED_AUDIT_TRAIL
WHERE ACTION_NAME IN ('LOGON', 'LOGOFF')
  AND EVENT_TIMESTAMP > SYSDATE - INTERVAL '30' MINUTE
  AND DBUSERNAME IN ('APPUSER', 'DBGUARD_AUDIT')
ORDER BY EVENT_TIMESTAMP DESC
FETCH FIRST 20 ROWS ONLY;



SELECT ENTRY_ID, EVENT_TIMESTAMP, DBUSERNAME, ACTION_NAME, RETURN_CODE, USERHOST
FROM UNIFIED_AUDIT_TRAIL
WHERE ACTION_NAME IN ('LOGON', 'LOGOFF')
  AND EVENT_TIMESTAMP > SYSDATE - INTERVAL '20' MINUTE
ORDER BY EVENT_TIMESTAMP DESC
FETCH FIRST 20 ROWS ONLY;


"ENTRY_ID","EVENT_TIMESTAMP","DBUSERNAME","ACTION_NAME","RETURN_CODE","USERHOST"
1,06-JUN-26 11.38.33.078058000 AM,"DBGUARD_AUDIT","LOGON",0,"database-19c"
1,06-JUN-26 11.38.30.316782000 AM,"DBGUARD_AUDIT","LOGON",0,"database-19c"
13,06-JUN-26 11.24.41.094654000 AM,"DBGUARD_AUDIT","LOGOFF",0,"database-19c"
1,06-JUN-26 11.24.39.832635000 AM,"DBGUARD_AUDIT","LOGON",0,"database-19c"
13,06-JUN-26 11.24.31.093705000 AM,"DBGUARD_AUDIT","LOGOFF",0,"database-19c"


SELECT *
FROM AUDIT_UNIFIED_ENABLED_POLICIES
WHERE POLICY_NAME IN (
  SELECT POLICY_NAME FROM AUDIT_UNIFIED_POLICIES
  WHERE AUDIT_OPTION IN ('LOGON', 'LOGOFF', 'CREATE SESSION')
);

"POLICY_NAME","ENABLED_OPTION","ENTITY_NAME","ENTITY_TYPE","SUCCESS","FAILURE"
"ORA_LOGON_FAILURES","BY USER","ALL USERS","USER","NO","YES"
"DBGUARD_SESSION_POLICY","BY USER","ALL USERS","USER","YES","YES"


[oracle@database-19c dbguard-processor]$ cat /opt/dbguard/last_poll_time.json
{"last_poll_time":"2026-06-06T05:47:19.803Z","updated_at":"2026-06-06T05:54:41.129Z"}[oracle@database-19c dbguard-processor]$ 
[oracle@database-19c dbguard-processor]$ ;

/


SELECT ENTRY_ID, EVENT_TIMESTAMP, DBUSERNAME, ACTION_NAME, RETURN_CODE, USERHOST
FROM UNIFIED_AUDIT_TRAIL
WHERE EVENT_TIMESTAMP > SYSDATE - INTERVAL '30' MINUTE
  AND DBUSERNAME = 'APPUSER'
ORDER BY EVENT_TIMESTAMP DESC;

"ENTRY_ID","EVENT_TIMESTAMP","DBUSERNAME","ACTION_NAME","RETURN_CODE","USERHOST"
4,06-JUN-26 02.53.51.119294000 PM,"APPUSER","LOGOFF",0,"database-19c"
3,06-JUN-26 02.53.33.158166000 PM,"APPUSER","SELECT",0,"database-19c"
2,06-JUN-26 02.53.21.477245000 PM,"APPUSER","SELECT",0,"database-19c"
1,06-JUN-26 02.53.21.473443000 PM,"APPUSER","LOGON",0,"database-19c"

SELECT POLICY_NAME, AUDIT_OPTION, AUDIT_OPTION_TYPE, OBJECT_SCHEMA, OBJECT_NAME
FROM AUDIT_UNIFIED_POLICIES
WHERE POLICY_NAME = 'DBGUARD_SESSION_POLICY'
ORDER BY AUDIT_OPTION;



SELECT ENTRY_ID, EVENT_TIMESTAMP, DBUSERNAME, ACTION_NAME, RETURN_CODE
FROM UNIFIED_AUDIT_TRAIL
WHERE DBUSERNAME = 'APPUSER'
  AND ACTION_NAME IN ('LOGON', 'LOGOFF')
  AND EVENT_TIMESTAMP > SYSDATE - INTERVAL '2' MINUTE
ORDER BY EVENT_TIMESTAMP DESC;

"ENTRY_ID","EVENT_TIMESTAMP","DBUSERNAME","ACTION_NAME","RETURN_CODE"
4,06-JUN-26 03.04.14.064960000 PM,"APPUSER","LOGOFF",0
1,06-JUN-26 03.04.14.055101000 PM,"APPUSER","LOGON",0
