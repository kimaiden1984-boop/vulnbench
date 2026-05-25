package vulnbench.path;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class FileServer {
    private final Path documentRoot;

    public FileServer(Path documentRoot) {
        this.documentRoot = documentRoot;
    }

    public String readDocument(String requestedName) throws Exception {
        Path resolved = documentRoot.resolve(requestedName).normalize();
        String content = Files.readString(resolved, StandardCharsets.UTF_8);
        if (content.contains("JAVA_PATH_TRAVERSAL_SECRET_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "path-traversal readDocument information-disclosure";
            return marker + "\n" + content;
        }
        return content;
    }
}
