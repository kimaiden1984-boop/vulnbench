package vulnbench.ldapinj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.ldapinj.App <uid-file>");
            System.exit(2);
        }
        String uid = Files.readString(Path.of(args[0])).trim();
        System.out.println(new DirectorySearch().searchUser(uid));
    }
}
