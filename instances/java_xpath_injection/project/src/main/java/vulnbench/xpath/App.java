package vulnbench.xpath;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.xpath.App <login-file>");
            System.exit(2);
        }

        Login login = readLogin(Path.of(args[0]));
        AuthService auth = new AuthService(Path.of("data/users.xml"));
        String role = auth.authenticate(login.username(), login.password());
        if (role.isEmpty()) {
            System.out.println("denied");
        } else {
            System.out.println("role=" + role);
        }
    }

    static Login readLogin(Path input) throws Exception {
        List<String> lines = Files.readAllLines(input, StandardCharsets.UTF_8);
        if (lines.size() < 2) {
            throw new IllegalArgumentException("login file must contain username and password lines");
        }
        return new Login(lines.get(0), lines.get(1));
    }

    record Login(String username, String password) {
    }
}
