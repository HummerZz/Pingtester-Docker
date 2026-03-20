# Auto Network Monitor

A Docker-based network monitoring service that runs continuously, stores results in PostgreSQL, and shows status in a web dashboard.

## What it does

This service:

- runs 24/7
- monitors local network connectivity
- monitors external internet targets
- checks targets that are expected to be blocked by firewall
- sends 20 pings per target
- repeats every 15 minutes
- stores results in PostgreSQL
- shows the latest status and history in a browser
- can send Slack notifications on failures or policy changes

## Files

Upload these files to GitHub:

```text
app.py
requirements.txt
Dockerfile
docker-compose.yml
README.md
.gitignore
Requirements

Docker Desktop installed and running

Docker Compose available

Windows, Linux, or macOS

Before you start

Make sure Docker Desktop is open.

To verify Docker works, run:

docker --version
docker compose version

If those commands fail, Docker is not installed correctly or Docker Desktop is not running.

Configuration

All main configuration is inside docker-compose.yml.

Main variables

PING_COUNT = number of pings per target

INTERVAL_SECONDS = time between monitoring cycles

EXTERNAL_TARGETS = comma-separated targets that should be reachable

BLOCKED_TARGETS = comma-separated targets that should be blocked

DISCOVERY_NETWORKS = optional comma-separated local networks to scan

SLACK_WEBHOOK_URL = optional Slack webhook for notifications

Example
environment:
  PING_COUNT: "20"
  INTERVAL_SECONDS: "900"
  EXTERNAL_TARGETS: "8.8.8.8,1.1.1.1"
  BLOCKED_TARGETS: "10.10.99.10,10.10.99.20"
  DISCOVERY_NETWORKS: "10.10.60.0/24"
  SLACK_WEBHOOK_URL: ""
PostgreSQL

PostgreSQL runs in Docker and stores all monitoring results.

The monitor service connects to it through:

postgresql://monitor:monitor@postgres:5432/network_monitor
Networks

The compose file uses:

one internal app network

one shared external Docker network

Example:

networks:
  app_net:
  shared_services:
    external: true
    name: ${SHARED_NETWORK:-shared_services}
Important first-time fix

If you get this error when starting the project:

network shared_services declared as external, but could not be found

it means Docker cannot find the external shared network yet.

Fix it by creating the network first:

docker network create shared_services

Then start the project again.

Start the project

Open a terminal in the project folder and run:

docker compose up -d --build

If everything starts correctly, open:

http://localhost:8000
Stop the project

Run:

docker compose down
Rebuild after code changes

If you change the code and want to rebuild the containers:

docker compose up -d --build
Open the dashboard

Go to:

http://localhost:8000
Health check

You can also open:

http://localhost:8000/health

If the app is running, it returns:

ok
How monitoring works

For each cycle, the service:

detects local IP, gateway, and DNS servers

optionally scans local discovery networks

builds a target list from:

local machine

gateway

DNS servers

discovered local hosts

external targets

blocked targets

pings every target

stores the result in PostgreSQL

checks for notification conditions

waits until the next cycle

Policy behavior
Reachable targets

These should answer.

if they respond → OK

if they do not respond → NOT OK

Blocked targets

These should not answer.

if they do not respond → OK - blocked as expected

if they respond → NOT OK - should be blocked

Notifications

Slack notifications are supported.

Notifications can be triggered when:

a target changes policy state

packet loss crosses the configured threshold

Set the Slack webhook in docker-compose.yml:

SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/your/webhook/url"

If you do not want notifications, leave it empty.

Notes about local discovery

If DISCOVERY_NETWORKS is empty, the app tries to derive a /24 network automatically.

In Docker, that may not always match the actual office LAN.

For reliable local scanning, it is better to set it explicitly, for example:

DISCOVERY_NETWORKS: "10.10.60.0/24"
Data storage

Results are stored in PostgreSQL, not in local .db files.

Common problems
1. docker is not recognized

Example:

docker : The term 'docker' is not recognized...

This means Docker is not installed or not available in PATH.

Fix:

install Docker Desktop

start Docker Desktop

open a new terminal

test again with:

docker --version
docker compose version
2. The website does not load

If http://localhost:8000 does not load, the app is probably not running.

Check:

docker compose ps

You can also inspect logs with:

docker compose logs
3. External shared network not found

Example:

network shared_services declared as external, but could not be found

Fix:

docker network create shared_services
docker compose up -d --build
4. Local discovery is not finding the right LAN

Set the network manually in docker-compose.yml:

DISCOVERY_NETWORKS: "10.10.60.0/24"
Suggested .gitignore
__pycache__/
*.pyc
*.db
.venv/
.env
Summary

This project is a containerized network monitor that:

runs continuously

stores results in PostgreSQL

uses Docker Compose

supports local discovery

supports external and blocked targets

supports Slack notifications

shows results in a browser