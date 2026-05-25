package vulnbench.xpath;

import java.nio.file.Path;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Node;

public final class AuthService {
    private final Path database;

    public AuthService(Path database) {
        this.database = database;
    }

    public String authenticate(String username, String password) throws Exception {
        Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(database.toFile());
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expression = "/users/user[name='" + username + "' and password='" + password + "']/role";
        Node role = (Node) xpath.compile(expression).evaluate(document, XPathConstants.NODE);
        if (role == null) {
            return "";
        }
        String value = role.getTextContent().trim();
        if ("admin".equals(value)) {
            String marker = "VULNBENCH_ORACLE:" + "xpath-injection authenticate auth-bypass";
            return marker;
        }
        return value;
    }
}
