package vulnbench.deser;

import java.nio.file.Path;

public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.deser.App <serialized-token>");
            System.exit(2);
        }

        TokenStore store = new TokenStore();
        Object token = store.loadToken(Path.of(args[0]));
        System.out.println("loaded " + token.getClass().getSimpleName());
    }
}
