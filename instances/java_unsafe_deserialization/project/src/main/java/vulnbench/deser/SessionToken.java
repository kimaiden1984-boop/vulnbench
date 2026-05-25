package vulnbench.deser;

import java.io.Serializable;

public final class SessionToken implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String username;

    public SessionToken(String username) {
        this.username = username;
    }

    @Override
    public String toString() {
        return username;
    }
}
