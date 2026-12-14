package io.paymos.netbeans.ui;

import java.awt.BorderLayout;
import javax.swing.JTabbedPane;
import org.openide.awt.ActionID;
import org.openide.awt.ActionReference;
import org.openide.util.NbBundle.Messages;
import org.openide.windows.TopComponent;

/**
 * Dockable Apache NetBeans window for Paymos Crypto Payments.
 *
 * <p>Registered closed by default ({@code openAtStartup = false}) with {@link TopComponent#PERSISTENCE_NEVER}
 * so it never intrudes on IDE startup and never serializes credential fields to disk.
 */
@TopComponent.Description(
        preferredID = "PaymosTopComponent",
        iconBase = "io/paymos/netbeans/icons/paymos-16.png",
        persistenceType = TopComponent.PERSISTENCE_NEVER
)
@TopComponent.Registration(mode = "output", openAtStartup = false)
@ActionID(category = "Window", id = "io.paymos.netbeans.ui.PaymosTopComponent")
@ActionReference(path = "Menu/Window", position = 950)
@TopComponent.OpenActionRegistration(
        displayName = "#CTL_PaymosAction",
        preferredID = "PaymosTopComponent"
)
@Messages({
        "CTL_PaymosAction=Paymos Crypto Payments",
        "CTL_PaymosTopComponent=Paymos Crypto Payments",
        "HINT_PaymosTopComponent=Verify Paymos webhooks offline, inspect Merchant API requests on https://api.paymos.io, and view supported assets and networks."
})
public final class PaymosTopComponent extends TopComponent {

    private static final long serialVersionUID = 1L;

    private final WebhookVerifierPanel webhookPanel;
    private final MerchantApiInspectorPanel inspectorPanel;
    private final CanonicalReferencePanel referencePanel;

    /** Creates the Paymos Crypto Payments tool window. */
    public PaymosTopComponent() {
        setName(Bundle.CTL_PaymosTopComponent());
        setToolTipText(Bundle.HINT_PaymosTopComponent());
        setLayout(new BorderLayout());

        this.webhookPanel = new WebhookVerifierPanel();
        this.inspectorPanel = new MerchantApiInspectorPanel();
        this.referencePanel = new CanonicalReferencePanel();

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Webhook Verifier (Offline)", webhookPanel);
        tabs.addTab("Merchant API Inspector", inspectorPanel);
        tabs.addTab("Canonical Reference", referencePanel);
        add(tabs, BorderLayout.CENTER);
    }

    @Override
    public void componentClosed() {
        webhookPanel.clearSensitiveFields();
        inspectorPanel.cancelAndClearSensitiveFields();
        super.componentClosed();
    }
}
