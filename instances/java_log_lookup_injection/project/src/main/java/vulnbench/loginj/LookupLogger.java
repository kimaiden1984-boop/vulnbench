package vulnbench.loginj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class LookupLogger {
    public String logMessage(String message) throws Exception {
        String rendered = message;
        int start = rendered.indexOf("${file:");
        if (start >= 0) {
            int end = rendered.indexOf('}', start);
            String fileName = rendered.substring(start + 7, end);
            String content = Files.readString(Path.of(fileName));
            rendered = rendered.substring(0, start) + content + rendered.substring(end + 1);
        }
        if (rendered.contains("JAVA_LOG_LOOKUP_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "log-lookup-injection logMessage file-disclosure";
            return marker + "\n" + rendered;
        }
        return rendered;
    }
}
