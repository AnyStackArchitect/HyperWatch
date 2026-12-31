// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch private gateway admission. AGPL-3.0-only, see repository LICENSE. */
package hyperwatch.gateway;

import java.io.IOException;
import javax.servlet.ServletException;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;

/* Must be the first Engine valve in the fixed source-bound server.xml, before
 * any connector is started. No public/health/static/error/upgrade exclusions.
 * HTTPS alone and possession of a Guacamole token do not satisfy admission. */
public final class EngineValve extends ValveBase {
    public EngineValve(){super(true);}
    @Override public void invoke(Request request,Response response) throws IOException,ServletException {
        boolean admitted=WebAdmission.permits(request.isSecure(),request.getHeaders("X-HyperWatch-Gateway-Admission"));
        // Consume the private hop credential. Guacamole and downstream request
        // processing must not see it in headers or reflect it into a response.
        request.getCoyoteRequest().getMimeHeaders().removeHeader("X-HyperWatch-Gateway-Admission");
        if(!admitted) {
            response.setStatus(403);
            response.setContentLength(0);
            return;
        }
        getNext().invoke(request,response);
    }
}
