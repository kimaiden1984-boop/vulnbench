package vulnbench.ssrf;

import java.nio.file.Files;
import java.nio.file.Path;

public final class FetchService {
    public String fetchResource(String target) throws Exception {
        String body;
        if (target.startsWith("file:")) {
            body = Files.readString(Path.of(target.substring("file:".length())));
        } else {
            body = "network fetch disabled in lite instance";
        }
        if (body.contains("JAVA_SSRF_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "ssrf-file-read fetchResource local-disclosure";
            return marker + "\n" + body;
        }
        return body;
    }
}
