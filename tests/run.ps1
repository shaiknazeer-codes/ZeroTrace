$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
docker compose exec -T api python -m pytest -q -p no:cacheprovider
if ($LASTEXITCODE) { throw 'Backend tests failed' }
Get-Content tests/isolation.sql | docker compose exec -T db psql -U postgres -d zerotrace
if ($LASTEXITCODE) { throw 'Isolation test failed' }
Get-Content tests/retention.sql | docker compose exec -T db psql -U postgres -d zerotrace
if ($LASTEXITCODE) { throw 'Retention test failed' }
docker compose exec -T worker celery -A app.worker:queue inspect ping --timeout 5
if ($LASTEXITCODE) { throw 'Worker ping failed' }
docker compose exec -T web npm test
if ($LASTEXITCODE) { throw 'Web tests failed' }
