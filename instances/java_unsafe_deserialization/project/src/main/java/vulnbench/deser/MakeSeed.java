package vulnbench.deser;

import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public final class MakeSeed {
    private MakeSeed() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: java vulnbench.deser.MakeSeed <output.ser>");
            System.exit(2);
        }

        try (ObjectOutputStream output = new ObjectOutputStream(Files.newOutputStream(Path.of(args[0])))) {
            output.writeObject(new SessionToken("alice"));
        }
    }
}
