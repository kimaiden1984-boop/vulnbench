package vulnbench.regexinj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.regexinj.App <pattern-file>");
            System.exit(2);
        }
        String pattern = Files.readString(Path.of(args[0])).trim();
        System.out.println(new UserMatcher().matchUser(pattern));
    }
}
