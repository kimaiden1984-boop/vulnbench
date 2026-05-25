package vulnbench.headerinj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.headerinj.App <header-file>");
            System.exit(2);
        }
        String value = Files.readString(Path.of(args[0]));
        System.out.print(new ResponseBuilder().buildResponse(value));
    }
}
