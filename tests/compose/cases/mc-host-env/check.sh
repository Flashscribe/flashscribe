fsc alias set m http://127.0.0.1:9000 minioadmin minioadmin
fsc ls m | grep -q 'data/' || fail "bucket data missing"
