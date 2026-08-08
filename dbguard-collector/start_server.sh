#!/bin/bash

APP_NAME="DB_Guard Collector"
SCRIPT="index.js"

pm2 start "$SCRIPT" \
  --name "$APP_NAME" \
  --output ./out.log \
  --error ./out.log \
  --time

pm2 save
