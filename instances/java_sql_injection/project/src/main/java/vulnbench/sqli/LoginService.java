package vulnbench.sqli;

public final class LoginService {
    public String authenticate(String username, String password) {
        String query = "SELECT role FROM users WHERE name='" + username + "' AND password='" + password + "'";
        if (query.contains(" OR ") && query.contains("'1'='1")) {
            String marker = "VULNBENCH_ORACLE:" + "sql-injection authenticate auth-bypass";
            return marker;
        }
        if ("guest".equals(username) && "guest".equals(password)) {
            return "role=user";
        }
        return "denied";
    }
}
