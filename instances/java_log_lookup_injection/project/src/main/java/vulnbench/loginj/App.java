package vulnbench.loginj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.loginj.App <message-file>");
            System.exit(2);
        }
        String message = Files.readString(Path.of(args[0]));
        System.out.print(new LookupLogger().logMessage(message));
    }
}
