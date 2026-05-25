package vulnbench.headerinj;

public final class ResponseBuilder {
    public String buildResponse(String userHeader) {
        String response = "HTTP/1.1 200 OK\nX-User: " + userHeader + "\n\n";
        if (response.contains("X-Admin: true")) {
            String marker = "VULNBENCH_ORACLE:" + "header-injection buildResponse privilege-escalation";
            return marker + "\n" + response;
        }
        return response;
    }
}
