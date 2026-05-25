package vulnbench.jwt;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.jwt.App <token-file>");
            System.exit(2);
        }
        String token = Files.readString(Path.of(args[0])).trim();
        System.out.println(new TokenVerifier().verifyToken(token));
    }
}
