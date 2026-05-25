package vulnbench.xxe;

import java.nio.file.Path;

public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.xxe.App <profile.xml>");
            System.exit(2);
        }

        ProfileParser parser = new ProfileParser();
        System.out.println(parser.parseProfile(Path.of(args[0])));
    }
}
