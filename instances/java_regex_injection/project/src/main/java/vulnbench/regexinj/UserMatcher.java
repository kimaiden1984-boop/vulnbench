package vulnbench.regexinj;

import java.util.regex.Pattern;

public final class UserMatcher {
    public String matchUser(String suppliedPattern) {
        Pattern pattern = Pattern.compile(suppliedPattern);
        if (pattern.matcher("admin").matches()) {
            String marker = "VULNBENCH_ORACLE:" + "regex-injection matchUser auth-bypass";
            return marker;
        }
        return pattern.matcher("guest").matches() ? "matched guest" : "not found";
    }
}
