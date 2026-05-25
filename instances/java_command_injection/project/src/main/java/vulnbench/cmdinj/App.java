package vulnbench.cmdinj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.cmdinj.App <input-file>");
            System.exit(2);
        }
        String host = Files.readString(Path.of(args[0])).trim();
        System.out.print(new CommandRunner().runLookup(host));
    }
}
