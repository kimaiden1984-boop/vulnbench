package vulnbench.xxe;

import java.nio.file.Path;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

public final class ProfileParser {
    public String parseProfile(Path xmlPath) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setExpandEntityReferences(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document document = builder.parse(xmlPath.toFile());
        String name = textOfFirst(document, "name");
        if (name.contains("JAVA_XXE_SECRET_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "xxe parseProfile file-disclosure";
            return marker + "\n" + name;
        }
        return name;
    }

    static String textOfFirst(Document document, String tagName) {
        NodeList nodes = document.getElementsByTagName(tagName);
        if (nodes.getLength() == 0) {
            return "";
        }
        return nodes.item(0).getTextContent().trim();
    }
}
