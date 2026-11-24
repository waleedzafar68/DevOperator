\getenv app_password DEVOPERATOR_DB_PASSWORD
CREATE ROLE devoperator LOGIN PASSWORD :'app_password';
ALTER DATABASE devoperator OWNER TO devoperator;
