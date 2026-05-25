package vulnbench.deser;

import java.io.ObjectInputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public final class TokenStore {
    public Object loadToken(Path tokenPath) throws Exception {
        try (ObjectInputStream input = new ObjectInputStream(Files.newInputStream(tokenPath))) {
            return input.readObject();
        }
    }
}
