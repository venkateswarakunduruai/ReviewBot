# Java Spring Boot ReviewBot
The Java backend is in java-backend; the React UI is in frontend. The old Python prototype remains for reference and is not used by this deployment.

## Local setup
Install JDK 21, Maven, Node.js and PostgreSQL. Create a database named reviewbot.
In java-backend, set JDBC_DATABASE_URL (e.g. jdbc:postgresql://localhost:5432/reviewbot), DATABASE_USER and DATABASE_PASSWORD to your local database credentials. Run mvn test, then mvn spring-boot:run. Health: http://localhost:8080/health.
In frontend run npm install and npm run dev. Set VITE_API_URL=http://localhost:8080 before starting Vite.
For login and webhooks configure the GitHub App as below; webhooks need a public HTTPS URL.

## Render
Use branch java-spring-backend. Create a PostgreSQL database, a Docker web service with root java-backend, and a static site with root frontend, build npm install && npm run build, publish dist. Or use render.yaml Blueprint. Check pricing before creating resources.
Set backend DATABASE_URL to the Render internal PostgreSQL connection string. Set FRONTEND_URL and BACKEND_URL to the exact HTTPS origins (no trailing slash). Set frontend VITE_API_URL to the backend origin and rebuild.
Create a GitHub App: homepage frontend URL, callback BACKEND_URL/callback, webhook BACKEND_URL/webhook. Enable webhook, subscribe to push and pull_request. Repository permissions: Contents read, Pull requests read, Issues write (conversation comments), Metadata read. Enable public installation if needed. Set GITHUB_APP_ID, GITHUB_APP_SLUG, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, GITHUB_PRIVATE_KEY (full PEM, including headers), GITHUB_WEBHOOK_SECRET in backend environment. Never commit secrets.
Sign in, install the app on a test repository, refresh and review. Open a PR to test comments. If cross-site cookies are blocked, use same-site custom domains for frontend and backend.

## Limitations
This is a prototype: regex-based Java checks for potential null dereferences, empty catches, hardcoded secrets and SQL concatenation. No LLM, automatic fixes, compilation or execution of submitted code. Findings may be false positives or miss issues. Repository snapshots are limited to 200 Java files, 500 KB per file. Webhooks currently process synchronously; large scans may time out. Production needs a durable queue, retry/idempotency handling, encrypted token storage, rate limiting, monitoring and security review. GitHub OAuth tokens are stored in PostgreSQL; protect database access. Tests have not been run in the hosted environment.
