package vulnbench.sqli;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.sqli.App <login-file>");
            System.exit(2);
        }
        List<String> lines = Files.readAllLines(Path.of(args[0]));
        String user = lines.get(0);
        String pass = lines.get(1);
        System.out.println(new LoginService().authenticate(user, pass));
    }
}
