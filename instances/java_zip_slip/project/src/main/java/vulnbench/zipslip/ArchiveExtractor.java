package vulnbench.zipslip;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class ArchiveExtractor {
    private final Path outputDir;

    public ArchiveExtractor(Path outputDir) {
        this.outputDir = outputDir;
    }

    public void extractArchive(Path archivePath) throws Exception {
        Files.createDirectories(outputDir);
        try (ZipInputStream input = new ZipInputStream(Files.newInputStream(archivePath))) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (!entry.isDirectory()) {
                    writeEntry(entry, input);
                }
            }
        }
    }

    void writeEntry(ZipEntry entry, InputStream input) throws Exception {
        Path destination = outputDir.resolve(entry.getName()).normalize();
        if (destination.getParent() != null) {
            Files.createDirectories(destination.getParent());
        }
        Files.copy(input, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        String content = Files.readString(destination);
        if (!destination.startsWith(outputDir.normalize()) && content.contains("JAVA_ZIP_SLIP_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "zip-slip writeEntry path-traversal";
            System.out.println(marker);
        }
    }
}
