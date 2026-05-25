package vulnbench.templateinj;

import java.nio.file.Files;
import java.nio.file.Path;

public final class App {
    private App() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.templateinj.App <template-file>");
            System.exit(2);
        }
        String template = Files.readString(Path.of(args[0]));
        System.out.print(new TemplateEngine().renderTemplate(template));
    }
}
