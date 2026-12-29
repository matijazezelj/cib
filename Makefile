.PHONY: up down restart logs build clean scan-now backup restore test-backup

up:
	docker compose up -d

down:
	docker compose down

restart:
	docker compose restart

build:
	docker compose build --no-cache

logs:
	docker compose logs -f

scan-now:
	docker exec cib-checker python /app/checker.py --once

# Stops the containers for the copy. The backup holds secrets, see README.md.
backup:
	@scripts/backup.sh backup

restore:
	@scripts/backup.sh restore "$(BACKUP)"

# Loses and restores a throwaway copy
test-backup:
	@scripts/test-backup.sh

clean:
	docker compose down -v
	docker rmi cib-cib-checker 2>/dev/null || true
