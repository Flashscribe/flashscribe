#!/bin/bash
echo "Starting Flashscribe..."
until [ -f /tmp/flashscribe-ready ]; do sleep 1; done
echo "Ready: the alias 'local' points at the server (admin / killercoda)."
