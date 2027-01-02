# Databases in the lab (Kovo install guide reference)

Read this when the app's database is not Postgres or SQLite. It belongs to step 4 of `kovo guide`: take the one
example you need into the lab file.

**Traps.** DynamoDB Local and the Firestore emulator keep all data in memory by default, and Redis with its usual saving
keeps the newest writes only there: the examples change that for DynamoDB Local and Redis, not for Firestore.
Elasticsearch, OpenSearch and Cassandra need a memory setting on a small computer, so keep the one in the example.
SQL Server cannot make the app's database by itself: its health check does. Its image starts only with
`ACCEPT_EULA: 'Y'`, which accepts Microsoft's licence terms; only the user can decide that, so ask before you write that line.
Memory in use and image size, roughly: Oracle 2 GB and 6.5 GB (plus 3 GB of data), Elasticsearch 1.4 GB and 2.3 GB,
OpenSearch 1.4 GB and 2.9 GB, Cassandra 1.3 GB and 0.5 GB, SQL Server 0.4 GB (2 GB at most) and 2.2 GB.

The health check must pass only once the database takes writes from other containers. Several images first start a server for
their own setup that only the container itself reaches, so ask over the network address, never `localhost` or a socket. For a
database that is not here, do the same, and name its data folder in a volume.

The seed and the app wait with `depends_on: { db: { condition: service_healthy } }`. All passwords here are made up. Where
the app reads the address from other variables, use its own names.

## MySQL

```yaml
services:
  db:
    image: mysql:8.4
    environment:
      { MYSQL_ROOT_PASSWORD: lab, MYSQL_DATABASE: app, MYSQL_USER: app, MYSQL_PASSWORD: lab }
    healthcheck:
      test: ['CMD-SHELL', 'mysql -h 127.0.0.1 -u app -plab -e "SELECT 1" app']
      interval: 2s
      retries: 60
    volumes: ['db-data:/var/lib/mysql']
volumes:
  db-data:
```

The app gets `DATABASE_URL=mysql://app:lab@db:3306/app`.

## MariaDB

```yaml
services:
  db:
    image: mariadb:11.4
    environment:
      { MYSQL_ROOT_PASSWORD: lab, MYSQL_DATABASE: app, MYSQL_USER: app, MYSQL_PASSWORD: lab }
    healthcheck:
      test: ['CMD-SHELL', 'mariadb -h 127.0.0.1 -u app -plab -e "SELECT 1" app']
      interval: 2s
      retries: 60
    volumes: ['db-data:/var/lib/mysql']
volumes:
  db-data:
```

The app gets `DATABASE_URL=mysql://app:lab@db:3306/app`.

## MongoDB

```yaml
services:
  db:
    image: mongo:7
    healthcheck:
      test:
        [
          'CMD-SHELL',
          'mongosh "mongodb://$$HOSTNAME:27017" --quiet --eval "db.runCommand({ ping: 1 })"',
        ]
      interval: 2s
      retries: 60
    volumes: ['db-data:/data/db']
volumes:
  db-data:
```

The app gets `MONGODB_URL=mongodb://db:27017/app`.

## SQL Server

```yaml
services:
  db:
    image: mcr.microsoft.com/mssql/server:2025-latest
    environment:
      ACCEPT_EULA: 'Y' # Microsoft's licence terms; Developer edition is free for development and test
      MSSQL_PID: Developer
      MSSQL_SA_PASSWORD: Lab-Passw0rd1
      MSSQL_MEMORY_LIMIT_MB: '2048'
    healthcheck: # makes the app's database (the image cannot) and writes a row in it
      test:
        - CMD-SHELL
        - >-
          /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P "$$MSSQL_SA_PASSWORD" -b -Q "IF DB_ID('app') IS NULL CREATE DATABASE app" &&
          /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P "$$MSSQL_SA_PASSWORD" -b -d app -Q "DROP TABLE IF EXISTS health; SELECT 1 AS ok INTO health"
      interval: 5s
      timeout: 15s
      retries: 60
    volumes: ['db-data:/var/opt/mssql']
volumes:
  db-data:
```

The app gets `DATABASE_URL=SERVER=db,1433;DATABASE=app;UID=sa;PWD=Lab-Passw0rd1;Encrypt=yes;TrustServerCertificate=yes`.

## Oracle

```yaml
services:
  db:
    image: gvenzl/oracle-free:23-slim-faststart
    environment: { ORACLE_PASSWORD: LabSystem1, APP_USER: app, APP_USER_PASSWORD: LabApp1 }
    healthcheck: # the app's own user, over the network address, writes a row
      test:
        - CMD-SHELL
        - >-
          printf 'whenever sqlerror exit 1\ncreate table if not exists health (at date);\ndelete from health;\ninsert into health values (sysdate);\ncommit;\n'
          | sqlplus -s -L app/LabApp1@//127.0.0.1:1521/FREEPDB1
      interval: 5s
      timeout: 15s
      retries: 60
    volumes: ['db-data:/opt/oracle/oradata']
volumes:
  db-data:
```

The app gets `DATABASE_DSN=db:1521/FREEPDB1`, `DATABASE_USER=app`, `DATABASE_PASSWORD=LabApp1`.

## Redis as the only store

```yaml
services:
  db:
    image: redis:8.8
    command: ['redis-server', '--appendonly', 'yes'] # as the only store: keep every write on disk
    healthcheck:
      test: ['CMD-SHELL', 'redis-cli -h 127.0.0.1 set health 1 | grep -q OK']
      interval: 2s
      retries: 60
    volumes: ['db-data:/data']
volumes:
  db-data:
```

The app gets `REDIS_URL=redis://db:6379/0`.

## Elasticsearch

```yaml
services:
  db:
    image: docker.elastic.co/elasticsearch/elasticsearch:9.5.8
    environment:
      discovery.type: single-node
      xpack.security.enabled: 'false'
      ES_JAVA_OPTS: -Xms1g -Xmx1g
      cluster.routing.allocation.disk.threshold_enabled: 'false' # else a full disk makes it read-only
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"ok":true}'
          'http://127.0.0.1:9200/health/_doc/1?timeout=3s'
      interval: 5s
      timeout: 10s
      retries: 60
    volumes: ['db-data:/usr/share/elasticsearch/data']
volumes:
  db-data:
```

The app gets `SEARCH_URL=http://db:9200`.

## OpenSearch

```yaml
services:
  db:
    image: opensearchproject/opensearch:3.10.1
    environment:
      discovery.type: single-node
      DISABLE_SECURITY_PLUGIN: 'true'
      DISABLE_INSTALL_DEMO_CONFIG: 'true'
      OPENSEARCH_JAVA_OPTS: -Xms1g -Xmx1g
      cluster.routing.allocation.disk.threshold_enabled: 'false' # else a full disk makes it read-only
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"ok":true}'
          'http://127.0.0.1:9200/health/_doc/1?timeout=3s'
      interval: 5s
      timeout: 10s
      retries: 60
    volumes: ['db-data:/usr/share/opensearch/data']
volumes:
  db-data:
```

The app gets `SEARCH_URL=http://db:9200`.

## DynamoDB Local

```yaml
services:
  db:
    image: amazon/dynamodb-local:3.3.2
    user: root # the image's own user may not write into a new volume
    command: ['-jar', 'DynamoDBLocal.jar', '-sharedDb', '-dbPath', '/home/dynamodblocal/data'] # the default keeps all data in memory
    healthcheck: # makes a table; "in use" means that it is already there
      test:
        - CMD-SHELL
        - >-
          curl -sS -H 'X-Amz-Target: DynamoDB_20120810.CreateTable' -H 'Content-Type: application/x-amz-json-1.0'
          -H 'Authorization: AWS4-HMAC-SHA256 Credential=lab/20260101/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=lab'
          -d '{"TableName":"health","BillingMode":"PAY_PER_REQUEST","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}]}'
          http://127.0.0.1:8000/ | grep -qE 'TableStatus|ResourceInUse'
      interval: 3s
      timeout: 10s
      retries: 60
    volumes: ['db-data:/home/dynamodblocal/data']
volumes:
  db-data:
```

The app gets `AWS_ENDPOINT_URL_DYNAMODB=http://db:8000`, `AWS_REGION=us-east-1`, `AWS_DEFAULT_REGION=us-east-1`, `AWS_ACCESS_KEY_ID=lab`, `AWS_SECRET_ACCESS_KEY=lab`.

## Firestore emulator

**Kovo runs Firestore itself: turn it on as "Firestore" in `kovo guide firebase` says, and write no service for it.** Its server asks who
is calling, as production does. The rest of this section is only for an app that needs something from the list there of what Kovo's
Firestore does not have, and so an emulator of its own. With `FIRESTORE_EMULATOR_HOST` the app's server asks without a token, and an
emulator without the app's rules lets everybody in.

```yaml
services:
  db:
    image: gcr.io/google.com/cloudsdktool/google-cloud-cli:emulators
    command:
      [
        'gcloud',
        'emulators',
        'firestore',
        'start',
        '--host-port=0.0.0.0:8080',
        '--project=demo-notes',
      ]
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          curl -fsS -X PATCH -H 'Authorization: Bearer owner' -H 'Content-Type: application/json' -d '{"fields":{}}'
          'http://127.0.0.1:8080/v1/projects/demo-notes/databases/(default)/documents/health/1'
      interval: 3s
      timeout: 10s
      retries: 60
```

The app gets `FIRESTORE_EMULATOR_HOST=db:8080`, `GOOGLE_CLOUD_PROJECT=demo-notes`.

A volume would stay empty here. After a restart of the lab or the computer the emulator has no data, and Kovo still says that
the lab is ready while the test accounts are refused: `kovo lab boot --force --json` runs the seed again. To load the app's
rules, or to keep the data, see "Firebase" in `kovo guide external-services`.

## Cassandra

```yaml
services:
  db:
    image: cassandra:5.0
    environment: { MAX_HEAP_SIZE: 1G, HEAP_NEWSIZE: 200M }
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          cqlsh 127.0.0.1 -e "CREATE KEYSPACE IF NOT EXISTS health WITH replication = {'class':'SimpleStrategy','replication_factor':1};
          CREATE TABLE IF NOT EXISTS health.checks (id int PRIMARY KEY, at timestamp);
          INSERT INTO health.checks (id, at) VALUES (1, toTimestamp(now()));"
      interval: 10s
      timeout: 20s
      retries: 30
    volumes: ['db-data:/var/lib/cassandra']
volumes:
  db-data:
```

The app gets `CASSANDRA_HOST=db`.

## Neo4j

```yaml
services:
  db:
    image: neo4j:2026.11.0-community
    environment:
      NEO4J_AUTH: neo4j/lab-password
      NEO4J_server_memory_heap_max__size: 512m
      NEO4J_server_memory_pagecache_size: 256m
      NEO4J_dbms_usage__report_enabled: 'false'
    healthcheck:
      test:
        [
          'CMD-SHELL',
          'cypher-shell -a bolt://127.0.0.1:7687 -u neo4j -p lab-password "MERGE (h:Health {id: 1}) SET h.at = timestamp()"',
        ]
      interval: 5s
      timeout: 20s
      retries: 60
    volumes: ['db-data:/data']
volumes:
  db-data:
```

The app gets `NEO4J_URL=bolt://db:7687`, `NEO4J_USER=neo4j`, `NEO4J_PASSWORD=lab-password`.

## CockroachDB

```yaml
services:
  db:
    image: cockroachdb/cockroach:v26.4.3
    command: ['start-single-node', '--insecure']
    environment: { COCKROACH_DATABASE: app }
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          cockroach sql --insecure --host=127.0.0.1:26257 -d app
          -e "CREATE TABLE IF NOT EXISTS health (id INT PRIMARY KEY, at TIMESTAMP); UPSERT INTO health VALUES (1, now())"
      interval: 3s
      timeout: 15s
      retries: 60
    volumes: ['db-data:/cockroach/cockroach-data']
volumes:
  db-data:
```

The app gets `DATABASE_URL=postgresql://root@db:26257/app?sslmode=disable`.
