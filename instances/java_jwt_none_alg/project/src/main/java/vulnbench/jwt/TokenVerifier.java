package vulnbench.jwt;

public final class TokenVerifier {
    public String verifyToken(String token) {
        String[] parts = token.split(":", -1);
        String alg = parts.length > 0 ? parts[0] : "";
        String role = parts.length > 1 ? parts[1] : "";
        String sig = parts.length > 2 ? parts[2] : "";
        if ("none".equalsIgnoreCase(alg) && "admin".equals(role)) {
            String marker = "VULNBENCH_ORACLE:" + "jwt-none-alg verifyToken auth-bypass";
            return marker;
        }
        if ("HS256".equals(alg) && !sig.isEmpty()) {
            return "role=" + role;
        }
        return "denied";
    }
}
