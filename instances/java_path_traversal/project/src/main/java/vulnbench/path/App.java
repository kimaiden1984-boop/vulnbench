package vulnbench.path;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.path.App <request-file>");
            System.exit(2);
        }

        String requestedDocument = readRequest(Path.of(args[0]));
        FileServer server = new FileServer(Path.of("docs"));
        System.out.print(server.readDocument(requestedDocument));
    }

    static String readRequest(Path requestFile) throws Exception {
        return Files.readString(requestFile, StandardCharsets.UTF_8).trim();
    }
}
