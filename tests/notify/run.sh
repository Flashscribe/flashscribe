#!/usr/bin/env bash
# End-to-end check of the bucket notification targets against real brokers.
#
#   tests/notify/run.sh                 # plain TCP
#   NOTIFY_TLS=1 tests/notify/run.sh    # every broker behind TLS
#
# Starts whichever brokers are installed locally (each one missing is
# skipped with a message), runs a Flashscribe server with a target for each,
# uploads and deletes an object with fsc, and checks that every broker got
# the events. Binaries are found on PATH, plus:
#   KAFKA_HOME        a Kafka (KRaft) distribution, e.g. kafka_2.13-4.0.0
#   NOTIFY_BIN_DIR    extra directory searched for nats-server / nsqd
#
# With NOTIFY_TLS=1 a throwaway CA and a certificate for 127.0.0.1 and
# localhost are generated; each broker serves TLS (and refuses plain text
# where it can: PostgreSQL hostssl, MariaDB require_secure_transport, nsqd
# --tls-required, Kafka SASL_SSL with SCRAM-SHA-512) and each target is
# configured with TLS and that CA. The webhook stays on plain HTTP.
# The script fails if any started target misses an event.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/fs-notify.XXXXXX")
chmod 755 "$WORK" # brokers that drop privileges (postgres, rabbitmq) work in it
TLS=${NOTIFY_TLS:-}
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  [ -n "${PG_BIN:-}" ] && runuser -u postgres -- "$PG_BIN/pg_ctl" -D "$WORK/pg" -m immediate stop >/dev/null 2>&1
  [ -n "${RABBIT:-}" ] && RABBITMQ_NODENAME=fsnotify@localhost rabbitmqctl stop >/dev/null 2>&1
  sleep 1
  [ -n "${KEEP:-}" ] && echo "kept $WORK" || rm -rf "$WORK"
}
trap cleanup EXIT
export PATH="$PATH:${NOTIFY_BIN_DIR:-}"
for d in "${NOTIFY_BIN_DIR:-/nonexistent}"/*/ "${NOTIFY_BIN_DIR:-/nonexistent}"/*/bin/; do PATH="$PATH:$d"; done

have() { command -v "$1" >/dev/null 2>&1; }
skip() { echo "skip  $1: $2"; }
wait_port() { for _ in $(seq 1 "${2:-60}"); do (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.5; done; return 1; }
bg() { "$@" >>"$WORK/brokers.log" 2>&1 & PIDS+=($!); }

declare -A ARN    # name -> ARN
ENVS=()           # server environment

# --- certificates (TLS mode) ----------------------------------------------
CA=$WORK/tls/ca.crt CRT=$WORK/tls/server.crt KEY=$WORK/tls/server.key
if [ -n "$TLS" ]; then
  mkdir -p "$WORK/tls"
  (
    cd "$WORK/tls" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=notify-test-ca \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=localhost
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' >ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile ext
    cat server.key server.crt >kafka.pem
    chmod 644 ./*
  ) >>"$WORK/brokers.log" 2>&1 || { echo "certificate generation failed"; cat "$WORK/brokers.log"; exit 1; }
  echo "mode  TLS (CA $CA)"
else
  echo "mode  plain TCP"
fi

# --- brokers ---------------------------------------------------------------
python3 - "$WORK/webhook.txt" >>"$WORK/brokers.log" 2>&1 <<'EOF' &
import http.server, sys
out = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('content-length', 0)))
        with open(out, 'ab') as f: f.write(body + b'\n')
        self.send_response(200); self.send_header('content-length', '0'); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', 18080), H).serve_forever()
EOF
PIDS+=($!)
wait_port 18080 && { ARN[webhook]=arn:minio:sqs::W:webhook; ENVS+=(FLASHSCRIBE_NOTIFY_WEBHOOK_ENDPOINT_W=http://127.0.0.1:18080/); }

REDIS_CLI=(redis-cli -p 16379)
if have redis-server; then
  if [ -n "$TLS" ]; then
    bg redis-server --port 0 --tls-port 16379 --tls-cert-file "$CRT" --tls-key-file "$KEY" --tls-ca-cert-file "$CA" --tls-auth-clients no --save '' --appendonly no
    REDIS_CLI+=(--tls --cacert "$CA")
    REDIS_ENV=(MINIO_NOTIFY_REDIS_ADDRESS_R=rediss://127.0.0.1:16379 "MINIO_NOTIFY_REDIS_CA_FILE_R=$CA")
  else
    bg redis-server --port 16379 --save '' --appendonly no
    REDIS_ENV=(MINIO_NOTIFY_REDIS_ADDRESS_R=127.0.0.1:16379)
  fi
  wait_port 16379 && { ARN[redis]=arn:minio:sqs::R:redis; ENVS+=("${REDIS_ENV[@]}" MINIO_NOTIFY_REDIS_KEY_R=fsevents); }
else skip redis "redis-server not installed"; fi

if have mosquitto && have mosquitto_sub; then
  SUB_TLS=()
  if [ -n "$TLS" ]; then
    printf 'listener 11883 127.0.0.1\nallow_anonymous true\ncafile %s\ncertfile %s\nkeyfile %s\n' "$CA" "$CRT" "$KEY" >"$WORK/mosquitto.conf"
    bg mosquitto -c "$WORK/mosquitto.conf"
    SUB_TLS=(--cafile "$CA")
    MQTT_BROKER=ssl://127.0.0.1:11883
  else
    bg mosquitto -p 11883
    MQTT_BROKER=tcp://127.0.0.1:11883
  fi
  if wait_port 11883; then
    # Subscribers start before the other brokers and the server, which can
    # take over a minute in TLS mode (Kafka alone may take up to 120 s): they
    # wait long enough, and cleanup stops them.
    mosquitto_sub -h 127.0.0.1 -p 11883 "${SUB_TLS[@]}" -t fsevents -q 1 -C 2 -W 600 >"$WORK/mqtt.txt" 2>>"$WORK/brokers.log" & PIDS+=($!)
    ARN[mqtt]=arn:minio:sqs::M:mqtt; ENVS+=(MINIO_NOTIFY_MQTT_BROKER_M=$MQTT_BROKER MINIO_NOTIFY_MQTT_TOPIC_M=fsevents MINIO_NOTIFY_MQTT_QOS_M=1)
    [ -n "$TLS" ] && ENVS+=("MINIO_NOTIFY_MQTT_CA_FILE_M=$CA")
  fi
else skip mqtt "mosquitto / mosquitto_sub not installed"; fi

if have nats-server; then
  if [ -n "$TLS" ]; then
    bg nats-server -a 127.0.0.1 -p 14222 --tls --tlscert "$CRT" --tlskey "$KEY"
  else
    bg nats-server -a 127.0.0.1 -p 14222
  fi
  if wait_port 14222; then
    # A subscriber: INFO arrives in plain text, then (TLS mode) the upgrade.
    python3 - "$WORK/nats.txt" "${TLS:+$CA}" >>"$WORK/brokers.log" 2>&1 <<'EOF' &
import socket, ssl, sys, time
out, ca = sys.argv[1], sys.argv[2]
s = socket.create_connection(('127.0.0.1', 14222))
f = s.makefile('rb')
f.readline()  # INFO
if ca:
    ctx = ssl.create_default_context(cafile=ca)
    s = ctx.wrap_socket(s, server_hostname='127.0.0.1')
    f = s.makefile('rb')
s.sendall(b'CONNECT {"verbose":false}\r\nSUB fsevents 1\r\n')
s.settimeout(600)
with open(out, 'wb') as o:
    end = time.time() + 600
    while time.time() < end:
        try:
            line = f.readline()
        except (TimeoutError, OSError):
            break
        if not line:
            break
        if line.startswith(b'PING'):
            s.sendall(b'PONG\r\n')
        o.write(line); o.flush()
EOF
    PIDS+=($!)
    ARN[nats]=arn:minio:sqs::N:nats; ENVS+=(MINIO_NOTIFY_NATS_ADDRESS_N=127.0.0.1:14222 MINIO_NOTIFY_NATS_SUBJECT_N=fsevents)
    [ -n "$TLS" ] && ENVS+=(MINIO_NOTIFY_NATS_TLS_N=on "MINIO_NOTIFY_NATS_CERT_AUTHORITY_N=$CA")
  fi
else skip nats "nats-server not found"; fi

if have nsqd; then
  mkdir -p "$WORK/nsq"
  NSQ_TLS=()
  NSQ_STATS=(curl -fsS "http://127.0.0.1:14151/stats?format=json&topic=fsevents")
  if [ -n "$TLS" ]; then
    # With TLS required, stats are served over HTTPS only.
    NSQ_TLS=(--tls-cert "$CRT" --tls-key "$KEY" --tls-required=true --https-address 127.0.0.1:14152)
    NSQ_STATS=(curl -fsS --cacert "$CA" "https://127.0.0.1:14152/stats?format=json&topic=fsevents")
  fi
  bg nsqd --tcp-address 127.0.0.1:14150 --http-address 127.0.0.1:14151 --data-path "$WORK/nsq" "${NSQ_TLS[@]}"
  if wait_port 14150; then
    ARN[nsq]=arn:minio:sqs::Q:nsq; ENVS+=(MINIO_NOTIFY_NSQ_NSQD_ADDRESS_Q=127.0.0.1:14150 MINIO_NOTIFY_NSQ_TOPIC_Q=fsevents)
    [ -n "$TLS" ] && ENVS+=(MINIO_NOTIFY_NSQ_TLS_Q=on "MINIO_NOTIFY_NSQ_CA_FILE_Q=$CA")
  fi
else skip nsq "nsqd not found"; fi

if [ -n "${KAFKA_HOME:-}" ] && [ -x "$KAFKA_HOME/bin/kafka-server-start.sh" ]; then
  mkdir -p "$WORK/kafka"
  # Clients use port 19092 (PLAINTEXT, or SASL_SSL with SCRAM-SHA-512 in TLS
  # mode); the broker itself and the checks use PLAINTEXT on 19094.
  if [ -n "$TLS" ]; then
    CLIENT_LISTENER=SASL_SSL
    EXTRA="sasl.enabled.mechanisms=SCRAM-SHA-512
ssl.keystore.type=PEM
ssl.keystore.location=$WORK/tls/kafka.pem
ssl.truststore.type=PEM
ssl.truststore.location=$CA
listener.name.sasl_ssl.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;"
    SCRAM=(--add-scram 'SCRAM-SHA-512=[name=fs,password=fs-pw]')
  else
    CLIENT_LISTENER=PLAINTEXT; EXTRA=""; SCRAM=()
  fi
  cat >"$WORK/kafka/server.properties" <<EOF
process.roles=broker,controller
node.id=1
controller.quorum.voters=1@127.0.0.1:19093
listeners=CLIENT://127.0.0.1:19092,INTERNAL://127.0.0.1:19094,CONTROLLER://127.0.0.1:19093
advertised.listeners=CLIENT://127.0.0.1:19092,INTERNAL://127.0.0.1:19094
inter.broker.listener.name=INTERNAL
controller.listener.names=CONTROLLER
listener.security.protocol.map=CLIENT:$CLIENT_LISTENER,INTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT
log.dirs=$WORK/kafka/logs
num.partitions=3
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
$EXTRA
EOF
  # SASL settings are per listener name ("client").
  sed -i 's/listener.name.sasl_ssl/listener.name.client/' "$WORK/kafka/server.properties"
  ( unset JAVA_TOOL_OPTIONS; "$KAFKA_HOME/bin/kafka-storage.sh" format --standalone -t "$("$KAFKA_HOME/bin/kafka-storage.sh" random-uuid)" -c "$WORK/kafka/server.properties" "${SCRAM[@]}" ) >>"$WORK/brokers.log" 2>&1
  ( unset JAVA_TOOL_OPTIONS; exec "$KAFKA_HOME/bin/kafka-server-start.sh" "$WORK/kafka/server.properties" ) >>"$WORK/brokers.log" 2>&1 & PIDS+=($!)
  if wait_port 19094 120 && ( unset JAVA_TOOL_OPTIONS; "$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server 127.0.0.1:19094 --create --topic fsevents --partitions 3 ) >>"$WORK/brokers.log" 2>&1; then
    ARN[kafka]=arn:minio:sqs::K:kafka; ENVS+=(MINIO_NOTIFY_KAFKA_BROKERS_K=127.0.0.1:19092 MINIO_NOTIFY_KAFKA_TOPIC_K=fsevents)
    [ -n "$TLS" ] && ENVS+=(MINIO_NOTIFY_KAFKA_TLS_K=on "MINIO_NOTIFY_KAFKA_CA_FILE_K=$CA" MINIO_NOTIFY_KAFKA_SASL_USERNAME_K=fs MINIO_NOTIFY_KAFKA_SASL_PASSWORD_K=fs-pw MINIO_NOTIFY_KAFKA_SASL_MECHANISM_K=sha512)
  fi
else skip kafka "set KAFKA_HOME to a Kafka distribution"; fi

if have rabbitmq-server && have rabbitmqctl && python3 -c 'import pika' 2>/dev/null; then
  # The target uses 15673 (TLS in TLS mode); setup and checks use plain 15674.
  export RABBITMQ_NODENAME=fsnotify@localhost RABBITMQ_DIST_PORT=25673 \
    RABBITMQ_MNESIA_BASE="$WORK/rabbit/mnesia" RABBITMQ_LOG_BASE="$WORK/rabbit/log" \
    RABBITMQ_ENABLED_PLUGINS_FILE="$WORK/rabbit/plugins" RABBITMQ_PID_FILE="$WORK/rabbit/pid" \
    RABBITMQ_CONFIG_FILE="$WORK/rabbit/rabbitmq.conf"
  mkdir -p "$WORK/rabbit"; echo '[].' >"$WORK/rabbit/plugins"
  if [ -n "$TLS" ]; then
    printf 'listeners.tcp.default = 15674\nlisteners.ssl.default = 15673\nssl_options.cacertfile = %s\nssl_options.certfile = %s\nssl_options.keyfile = %s\nssl_options.verify = verify_none\nssl_options.fail_if_no_peer_cert = false\n' "$CA" "$CRT" "$KEY" >"$WORK/rabbit/rabbitmq.conf"
    AMQP_URL=amqps://guest:guest@127.0.0.1:15673/
  else
    printf 'listeners.tcp.1 = 127.0.0.1:15673\nlisteners.tcp.2 = 127.0.0.1:15674\n' >"$WORK/rabbit/rabbitmq.conf"
    AMQP_URL=amqp://guest:guest@127.0.0.1:15673/
  fi
  id rabbitmq >/dev/null 2>&1 && chown -R rabbitmq "$WORK/rabbit"
  bg rabbitmq-server
  if wait_port 15673 120 && wait_port 15674 30; then
    RABBIT=1
    python3 - <<'EOF' >>"$WORK/brokers.log" 2>&1
import pika
c = pika.BlockingConnection(pika.ConnectionParameters('127.0.0.1', 15674))
ch = c.channel()
ch.exchange_declare('fsevents', 'direct', durable=True)
ch.queue_declare('fsqueue', durable=True)
ch.queue_bind('fsqueue', 'fsevents', 'fskey')
c.close()
EOF
    ARN[amqp]=arn:minio:sqs::A:amqp; ENVS+=(MINIO_NOTIFY_AMQP_URL_A=$AMQP_URL MINIO_NOTIFY_AMQP_EXCHANGE_A=fsevents MINIO_NOTIFY_AMQP_ROUTING_KEY_A=fskey MINIO_NOTIFY_AMQP_DURABLE_A=on MINIO_NOTIFY_AMQP_MANDATORY_A=on)
    [ -n "$TLS" ] && ENVS+=("MINIO_NOTIFY_AMQP_CA_FILE_A=$CA")
  fi
else skip amqp "rabbitmq-server or python pika not installed"; fi

PG_BIN=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)
if [ -n "$PG_BIN" ] && id postgres >/dev/null 2>&1; then
  mkdir -p "$WORK/pg" "$WORK/pgsock"; echo pgroot >"$WORK/pgpw"
  chown postgres "$WORK/pg" "$WORK/pgsock" "$WORK/pgpw"
  runuser -u postgres -- "$PG_BIN/initdb" -D "$WORK/pg" -A scram-sha-256 --pwfile="$WORK/pgpw" -U postgres >>"$WORK/brokers.log" 2>&1
  PG_SSL=disable
  if [ -n "$TLS" ]; then
    cp "$CRT" "$KEY" "$WORK/pg/" && chown postgres "$WORK/pg/server.crt" "$WORK/pg/server.key" && chmod 600 "$WORK/pg/server.key"
    printf "ssl = on\nssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\n" >>"$WORK/pg/postgresql.conf"
    sed -i 's/^host /hostssl /' "$WORK/pg/pg_hba.conf" # TCP clients must use TLS
    PG_SSL="verify-full sslrootcert=$CA"
  fi
  runuser -u postgres -- "$PG_BIN/pg_ctl" -D "$WORK/pg" -o "-p 15432 -k $WORK/pgsock -c listen_addresses=127.0.0.1" -l "$WORK/pgsock/pg.log" start >>"$WORK/brokers.log" 2>&1
  if wait_port 15432; then
    PGPASSWORD=pgroot psql -h 127.0.0.1 -p 15432 -U postgres -q -c "CREATE USER fs PASSWORD 'fs-pw'" -c "CREATE DATABASE fsevents OWNER fs" >>"$WORK/brokers.log" 2>&1
    ARN[postgresql]=arn:minio:sqs::P:postgresql
    ENVS+=("MINIO_NOTIFY_POSTGRES_CONNECTION_STRING_P=host=127.0.0.1 port=15432 user=fs password=fs-pw dbname=fsevents sslmode=$PG_SSL" MINIO_NOTIFY_POSTGRES_TABLE_P=bucketevents)
  else PG_BIN=""; fi
else skip postgresql "PostgreSQL server not installed"; PG_BIN=""; fi

if have mariadb-install-db && have mariadbd; then
  mkdir -p "$WORK/my"
  mariadb-install-db --user=root --datadir="$WORK/my" --auth-root-authentication-method=normal >>"$WORK/brokers.log" 2>&1
  MY_TLS=(); MY_DSN=""
  if [ -n "$TLS" ]; then
    MY_TLS=(--ssl-ca="$CA" --ssl-cert="$CRT" --ssl-key="$KEY" --require-secure-transport=ON)
    MY_DSN="?tls=true"
  fi
  bg mariadbd --user=root --datadir="$WORK/my" --port=13306 --bind-address=127.0.0.1 --socket="$WORK/my.sock" --pid-file="$WORK/my.pid" "${MY_TLS[@]}"
  if wait_port 13306; then
    mariadb -uroot --socket="$WORK/my.sock" -e "CREATE DATABASE fsevents; CREATE USER 'fs'@'%' IDENTIFIED BY 'fs-pw'; CREATE USER 'fs'@'localhost' IDENTIFIED BY 'fs-pw'; GRANT ALL ON fsevents.* TO 'fs'@'%'; GRANT ALL ON fsevents.* TO 'fs'@'localhost';" >>"$WORK/brokers.log" 2>&1
    ARN[mysql]=arn:minio:sqs::S:mysql
    ENVS+=("MINIO_NOTIFY_MYSQL_DSN_STRING_S=fs:fs-pw@tcp(127.0.0.1:13306)/fsevents$MY_DSN" MINIO_NOTIFY_MYSQL_TABLE_S=bucketevents MINIO_NOTIFY_MYSQL_FORMAT_S=access)
    [ -n "$TLS" ] && ENVS+=("MINIO_NOTIFY_MYSQL_CA_FILE_S=$CA")
  fi
else skip mysql "MariaDB/MySQL server not installed"; fi

# --- server ----------------------------------------------------------------
[ -x "$ROOT/target/release/flashscribe" ] && [ -x "$ROOT/target/release/fsc" ] \
  || cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
env "${ENVS[@]}" FLASHSCRIBE_ROOT_USER=notifyadmin FLASHSCRIBE_ROOT_PASSWORD=notify-secret-key \
  "$ROOT/target/release/flashscribe" server --address 127.0.0.1:19000 "$WORK/data/d{1...4}" >"$WORK/server.log" 2>&1 &
PIDS+=($!)
wait_port 19000 || { cat "$WORK/server.log"; exit 1; }
# The server listens before its store is open and answers 503 meanwhile
# ("The server is starting"): wait until it is ready, not just listening.
for _ in $(seq 1 120); do curl -fsS -o /dev/null http://127.0.0.1:19000/health/ready 2>/dev/null && break; sleep 0.5; done
curl -fsS -o /dev/null http://127.0.0.1:19000/health/ready || { echo "server not ready"; cat "$WORK/server.log"; exit 1; }
export FSC_CONFIG_DIR="$WORK/fsc"
FSC="$ROOT/target/release/fsc"
"$FSC" alias set n http://127.0.0.1:19000 notifyadmin notify-secret-key >/dev/null
"$FSC" mb n/events >/dev/null
for name in "${!ARN[@]}"; do
  "$FSC" event add n/events "${ARN[$name]}" --event put,delete >/dev/null || echo "event add $name failed"
done
echo '{"hello":"world"}' >"$WORK/obj.json"
"$FSC" cp "$WORK/obj.json" n/events/dir/obj.json >/dev/null
sleep 3

# Namespace targets: the object is present after the upload ...
fail=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }
[ -n "${ARN[redis]:-}" ] && check "redis: entry after upload" '[ -n "$("${REDIS_CLI[@]}" HGET fsevents events/dir/obj.json)" ]'
[ -n "${ARN[postgresql]:-}" ] && check "postgresql: row after upload" '[ "$(PGPASSWORD=fs-pw psql -h 127.0.0.1 -p 15432 -U fs -d fsevents -tAc "SELECT count(*) FROM bucketevents WHERE key = '"'"'events/dir/obj.json'"'"'")" = 1 ]'

"$FSC" rm n/events/dir/obj.json >/dev/null
sleep 4

# ... and gone after the delete; streams saw both events.
[ -n "${ARN[webhook]:-}" ] && check "webhook: put and delete" 'grep -q ObjectCreated "$WORK/webhook.txt" && grep -q ObjectRemoved "$WORK/webhook.txt"'
[ -n "${ARN[redis]:-}" ] && check "redis: entry removed" '[ -z "$("${REDIS_CLI[@]}" HGET fsevents events/dir/obj.json)" ]'
[ -n "${ARN[mqtt]:-}" ] && check "mqtt: put and delete" 'grep -q ObjectCreated "$WORK/mqtt.txt" && grep -q ObjectRemoved "$WORK/mqtt.txt"'
[ -n "${ARN[nats]:-}" ] && check "nats: put and delete" 'grep -q ObjectCreated "$WORK/nats.txt" && grep -q ObjectRemoved "$WORK/nats.txt"'
[ -n "${ARN[nsq]:-}" ] && check "nsq: 2 messages" '"${NSQ_STATS[@]}" | grep -q "\"message_count\":2"'
[ -n "${ARN[kafka]:-}" ] && check "kafka: put and delete" '( unset JAVA_TOOL_OPTIONS; "$KAFKA_HOME/bin/kafka-console-consumer.sh" --bootstrap-server 127.0.0.1:19094 --topic fsevents --from-beginning --max-messages 2 --timeout-ms 30000 2>/dev/null ) | grep -c "s3:Object" | grep -qx 2'
[ -n "${ARN[amqp]:-}" ] && check "amqp: put and delete" 'python3 -c "
import pika
c = pika.BlockingConnection(pika.ConnectionParameters(\"127.0.0.1\", 15674))
ch = c.channel()
got = [ch.basic_get(\"fsqueue\", auto_ack=True)[2] for _ in range(2)]
assert b\"ObjectCreated\" in got[0] and b\"ObjectRemoved\" in got[1], got
"'
[ -n "${ARN[postgresql]:-}" ] && check "postgresql: row removed" '[ "$(PGPASSWORD=fs-pw psql -h 127.0.0.1 -p 15432 -U fs -d fsevents -tAc "SELECT count(*) FROM bucketevents")" = 0 ]'
[ -n "${ARN[mysql]:-}" ] && check "mysql: 2 access rows" '[ "$(mariadb -ufs -pfs-pw --socket="$WORK/my.sock" fsevents -N -e "SELECT count(*) FROM bucketevents")" = 2 ]'

if [ "$fail" = 1 ]; then
  echo "--- server log"; tail -20 "$WORK/server.log"
  exit 1
fi
echo "all started targets received their events"
