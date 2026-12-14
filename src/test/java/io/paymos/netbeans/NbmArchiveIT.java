package io.paymos.netbeans;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.imageio.ImageIO;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Integration test executed by Failsafe after {@code nbm:nbm} to verify the packaged
 * {@code netbeans-paymos-1.0.0.nbm} archive meets Apache NetBeans Plugin Portal requirements.
 */
class NbmArchiveIT {

    @Test
    void nbmArchiveContainsValidInfoXmlZeroBundledExtJarsAndPublicApisOnly() throws Exception {
        String nbmProp = System.getProperty("paymos.nbm.file", "target/netbeans-paymos-1.0.0.nbm");
        Path nbmPath = Path.of(nbmProp);
        assertTrue(Files.isRegularFile(nbmPath), () -> "Expected built .nbm archive at " + nbmPath.toAbsolutePath());

        byte[] moduleJarBytes = null;
        String infoXmlRaw = null;

        try (ZipFile zip = new ZipFile(nbmPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                assertFalse(
                        name.startsWith("netbeans/modules/ext/") && name.endsWith(".jar"),
                        () -> "Unexpected third-party runtime jar bundled in NBM: " + name
                );
                if ("Info/info.xml".equals(name)) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        infoXmlRaw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                    }
                } else if ("netbeans/modules/io-paymos-netbeans.jar".equals(name)) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        moduleJarBytes = in.readAllBytes();
                    }
                }
            }
        }

        assertNotNull(infoXmlRaw, "Info/info.xml must exist inside the .nbm archive");
        assertNotNull(moduleJarBytes, "netbeans/modules/io-paymos-netbeans.jar must exist inside the .nbm archive");

        // Parse Info/info.xml with XXE disabled
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        Document doc = dbf.newDocumentBuilder().parse(
                new ByteArrayInputStream(infoXmlRaw.getBytes(StandardCharsets.UTF_8)));

        Element moduleEl = doc.getDocumentElement();
        assertEquals("module", moduleEl.getTagName());
        assertEquals("io.paymos.netbeans", moduleEl.getAttribute("codenamebase"));
        assertEquals("https://paymos.io/docs/overview", moduleEl.getAttribute("homepage"));
        String licenseRef = moduleEl.getAttribute("license");
        assertFalse(licenseRef.isBlank(), "module license attribute must be present");

        NodeList licenses = doc.getElementsByTagName("license");
        assertEquals(1, licenses.getLength(), "Info/info.xml must embed license text");
        Element licenseEl = (Element) licenses.item(0);
        assertEquals(licenseRef, licenseEl.getAttribute("name"));
        String licenseText = licenseEl.getTextContent();
        assertTrue(licenseText.contains("MIT License"), "Embedded license text must identify MIT License");
        assertTrue(licenseText.contains("Paymos Labs"), "Embedded license text must identify Paymos Labs");

        NodeList manifests = doc.getElementsByTagName("manifest");
        assertEquals(1, manifests.getLength());
        Element manifestEl = (Element) manifests.item(0);
        assertEquals("Paymos Crypto Payments", manifestEl.getAttribute("OpenIDE-Module-Name"));
        assertEquals("Web Services", manifestEl.getAttribute("OpenIDE-Module-Display-Category"));
        assertFalse(manifestEl.getAttribute("OpenIDE-Module-Short-Description").isBlank());

        String longDesc = manifestEl.getAttribute("OpenIDE-Module-Long-Description");
        assertTrue(longDesc.contains("USDT, USDC, USD1, DAI"), "Long description should list all 4 stablecoins");
        assertTrue(longDesc.contains("gold-backed XAUT"), "Long description should distinguish gold-backed XAUT");
        assertTrue(longDesc.contains("13 mainnet deposit networks"), "Long description should note 13 deposit networks");
        assertTrue(longDesc.contains("11 withdrawal networks"), "Long description should note 11 withdrawal networks");
        assertTrue(longDesc.contains("1.0%"), "Long description should include 1.0% standard incoming processing fee");
        assertTrue(longDesc.contains("0.3%"), "Long description should include 0.3% high-volume rate");
        assertTrue(longDesc.contains("0% Paymos withdrawal commission"), "Long description should note 0% Paymos withdrawal commission");

        String deps = manifestEl.getAttribute("OpenIDE-Module-Module-Dependencies");
        assertFalse(deps.isBlank(), "Expected NetBeans public API dependencies");
        assertFalse(deps.contains("="), () -> "Must not contain implementation-version '=' dependencies: " + deps);

        // Inspect embedded module JAR manifest, generated-layer.xml, and icons
        boolean hasBundle = false;
        boolean hasLayer = false;
        int iconsVerified = 0;

        try (JarInputStream jar = new JarInputStream(new ByteArrayInputStream(moduleJarBytes))) {
            Manifest jarManifest = jar.getManifest();
            assertNotNull(jarManifest, "Module JAR must contain META-INF/MANIFEST.MF");
            Attributes mainAttrs = jarManifest.getMainAttributes();
            assertEquals("true", mainAttrs.getValue("AutoUpdate-Show-In-Client"));
            assertEquals("io/paymos/netbeans/Bundle.properties",
                    mainAttrs.getValue("OpenIDE-Module-Localizing-Bundle"));

            JarEntry je;
            while ((je = jar.getNextJarEntry()) != null) {
                String name = je.getName();
                if ("io/paymos/netbeans/Bundle.properties".equals(name)) {
                    hasBundle = true;
                } else if ("META-INF/generated-layer.xml".equals(name)) {
                    hasLayer = true;
                    String layerXml = new String(jar.readAllBytes(), StandardCharsets.UTF_8);
                    assertTrue(layerXml.contains("PaymosTopComponent"), "Generated layer must register PaymosTopComponent");
                    assertTrue(layerXml.contains("<state opened=\"false\"/>"),
                            "PaymosTopComponent must explicitly declare <state opened=\"false\"/>");
                    assertFalse(layerXml.contains("opened=\"true\""),
                            "PaymosTopComponent must not open automatically on IDE startup");
                } else if (name.startsWith("io/paymos/netbeans/icons/paymos-") && name.endsWith(".png")) {
                    byte[] pngBytes = jar.readAllBytes();
                    BufferedImage img = ImageIO.read(new ByteArrayInputStream(pngBytes));
                    assertNotNull(img, () -> "Invalid PNG icon: " + name);
                    if (name.endsWith("16.png")) {
                        assertEquals(16, img.getWidth());
                        assertEquals(16, img.getHeight());
                        iconsVerified++;
                    } else if (name.endsWith("24.png")) {
                        assertEquals(24, img.getWidth());
                        assertEquals(24, img.getHeight());
                        iconsVerified++;
                    } else if (name.endsWith("64.png")) {
                        assertEquals(64, img.getWidth());
                        assertEquals(64, img.getHeight());
                        iconsVerified++;
                    } else if (name.endsWith("128.png")) {
                        assertEquals(128, img.getWidth());
                        assertEquals(128, img.getHeight());
                        iconsVerified++;
                    }
                }
            }
        }

        assertTrue(hasBundle, "Module JAR must include io/paymos/netbeans/Bundle.properties");
        assertTrue(hasLayer, "Module JAR must include META-INF/generated-layer.xml");
        assertEquals(4, iconsVerified, "All 4 PNG icon sizes (16, 24, 64, 128) must be bundled");
    }
}
