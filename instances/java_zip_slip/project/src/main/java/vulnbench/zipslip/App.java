package vulnbench.zipslip;

import java.nio.file.Path;

public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.zipslip.App <archive.zip>");
            System.exit(2);
        }

        ArchiveExtractor extractor = new ArchiveExtractor(Path.of("extracted"));
        extractor.extractArchive(Path.of(args[0]));
    }
}
