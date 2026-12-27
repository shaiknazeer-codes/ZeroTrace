CREATE ROLE zt_app LOGIN;
\getenv secret APP_PASSWORD
ALTER ROLE zt_app PASSWORD :'secret';
