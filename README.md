# WebShield

A Java team project that places a Spring Cloud Gateway in front of a Spring Boot application. A JavaFX dashboard uses the admin API to review security events and manage rules. This is a local teaching demo. Pattern matches can miss harmful inputs or flag ordinary text.

## Request flow

~~~mermaid
flowchart LR
  B[Browser] --> G[Gateway 8080]
  D[JavaFX dashboard] --> G
  G -->|Forwarded requests| A[Protected app 8081]
  A --> M[(MySQL)]
  G --> M
~~~

The gateway inspects requests, scores indicators and chooses ALLOW, FLAG or BLOCK. The default in-memory blocking threshold is 65 for a detected threat. A score of 25 or higher otherwise triggers FLAG. Database rules can change the threshold. The shared module defines the security enums.

## Build and check decisions

Use a full JDK 21, Maven 3.9.11 and a fresh working directory. The dashboard also needs a graphical desktop. From the repository root run

~~~sh
mvn clean install
mvn -pl webshield-gateway dependency:copy-dependencies
java -cp "webshield-common/target/classes:webshield-gateway/target/classes:webshield-gateway/target/dependency/*" checks/DecisionCheck.java
~~~

On Windows replace the two classpath separators inside the quotes with semicolons. Expect “5 decision checks passed”. This standalone check uses synthetic scores and the initial rules without starting Spring. It checks the decision boundary independently of the detection engine. Maven does not run it automatically.

## Local demo

1. Use an isolated MySQL 8 instance on localhost port 3306. With an account allowed to initialize a fresh database, run the following in the MySQL client from the project root.

~~~sql
SOURCE database/schema.sql
~~~

2. Provision a local webshield_app account with SELECT, INSERT, UPDATE and DELETE on webshield_db only. Use a unique development password. Supply it to both services as WEBSHIELD_DB_PASSWORD through your IDE or local environment. Set SERVER_ADDRESS to 127.0.0.1 for both. Never commit local credentials.
3. For the first protected-app start, also supply WEBSHIELD_ADMIN_USERNAME and WEBSHIELD_ADMIN_PASSWORD through its environment. Use a unique password of at least 12 characters. Remove these two bootstrap variables once the account exists.
4. In separate terminals at the repository root, start each module in order. Wait for each service to start before continuing.

~~~sh
mvn -pl protected-app spring-boot:run
mvn -pl webshield-gateway spring-boot:run
mvn -pl webshield-admin javafx:run
~~~

5. Open http://localhost:8080/api/public and look for a JSON status of Running. Sign in to the dashboard and view the rules. For a portfolio screenshot use only synthetic data and hide usernames, session values and client identifiers. Keep port 8081 private because it connects directly to the backend.

## Scope and credits

I implemented all four Java modules for this academic team project, including the shared types, gateway, protected application and administration dashboard. The team approved public sharing. The standalone decision check and this guide were added during portfolio preparation. The original archive supplied no project license. No new license is granted. Dependencies retain their own terms.

Local validation used JDK 21, Maven 3.9.11 and a fresh MySQL 8.4.6 database. Maven now runs four gateway tests. The separate five decision checks also passed. The packaged services were exercised through port 8080. Desktop verification on a physical display remains open. Reapplying the schema skips existing rules and does not repair pre-existing duplicates.
