#!/bin/sh
# Linux/macOS version of guard-secrets.ps1: blocks accidental reads of real `.env` files
# while allowing `.env.example`, `.env.sample` and `.env.template`.
# Works on the raw JSON text so it needs nothing beyond POSIX tools.

deny() {
    printf '{"decision":"deny","reason":"%s"}\n' "$1"
    exit 0
}

# Drop the safe template names first; any `.env` that is left is a real one.
input=$(tr '\n' ' ' | sed -E 's/\.env\.(example|sample|template)([^A-Za-z0-9_.-]|$)/\2/g')
real_env='\.env(\.[A-Za-z0-9_.-]+)?'

case $input in
*'"read_file"'*)
    printf '%s' "$input" | grep -Eiq "\"Path\"[[:space:]]*:[[:space:]]*\"([^\"]*[/\\\\])?$real_env\"" &&
        deny 'Blocked by env-secret-guard: do not read real .env files (use .env.example instead).'
    ;;
*'"run_command"'*)
    printf '%s' "$input" | grep -Eiq "(^|[^A-Za-z0-9_-])(cat|less|more|head|tail|bat|type|gc|Get-Content|grep|sed|awk|source)[[:space:]]([^;|&]*[^A-Za-z0-9_.-])?$real_env([^A-Za-z0-9_-]|\$)" &&
        deny 'Blocked by env-secret-guard: command appears to read a real .env file (use .env.example instead).'
    ;;
esac

printf '{"decision":"allow"}\n'
