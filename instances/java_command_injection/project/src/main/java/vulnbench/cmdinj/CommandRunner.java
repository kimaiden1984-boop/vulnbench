package vulnbench.cmdinj;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public final class CommandRunner {
    public String runLookup(String host) throws Exception {
        String command = "printf lookup-" + host;
        Process process = new ProcessBuilder("sh", "-c", command).redirectErrorStream(true).start();
        String output;
        try (InputStream stream = process.getInputStream()) {
            output = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
        process.waitFor();
        if (output.contains("JAVA_CMD_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "command-injection runLookup shell-execution";
            return marker + "\n" + output;
        }
        return output;
    }
}
