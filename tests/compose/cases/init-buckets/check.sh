# The bucket exists and is public: anonymous writes and reads work.
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary hello http://127.0.0.1:9000/somebucketname/anon.txt)
[ "$code" = 200 ] || fail "anonymous PUT answered $code"
[ "$(curl -fsS http://127.0.0.1:9000/somebucketname/anon.txt)" = hello ] || fail "anonymous GET"
