package generiek;

import generiek.model.EnrollmentRequest;
import okhttp3.OkHttpClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.OkHttp3ClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
public class ServiceRegistry {

    private final String serviceRegistryBaseURL;
    private final String brokerMailUser;
    private final String brokerMailPassword;
    private final RestTemplate restTemplate;

    public ServiceRegistry(
            @Value("${broker.service_registry_base_url}") String serviceRegistryBaseURL,
            @Value("${broker_mail.user}") String brokerMailUser,
            @Value("${broker_mail.password}") String brokerMailPassword,
            @Value("${config.connection_timeout_millis}") int connectionTimeoutMillis) {
        this.serviceRegistryBaseURL = serviceRegistryBaseURL;
        this.brokerMailUser = brokerMailUser;
        this.brokerMailPassword = brokerMailPassword;
        OkHttpClient.Builder builder = new OkHttpClient.Builder();
        builder.connectTimeout(connectionTimeoutMillis, TimeUnit.MILLISECONDS);
        builder.readTimeout(connectionTimeoutMillis, TimeUnit.MILLISECONDS);
        builder.retryOnConnectionFailure(true);
        this.restTemplate = new RestTemplate(new OkHttp3ClientHttpRequestFactory(builder.build()));
    }

    @SuppressWarnings("unchecked")
    public Map<String, Boolean> validate(EnrollmentRequest enrollmentRequest) {
        //Only personURI/homeInstitution (and optionally associationsURI) are ever read on the
        //receiving end - send just those instead of the whole object, so that serializing any other
        //field on EnrollmentRequest (e.g. the LocalDate custom-agreement fields) can never break this.
        Map<String, String> body = new HashMap<>();
        body.put("personURI", enrollmentRequest.getPersonURI());
        body.put("homeInstitution", enrollmentRequest.getHomeInstitution());
        return restTemplate.postForEntity(
                this.serviceRegistryBaseURL + "/api/validate-service-registry-endpoints",
                new HttpEntity<>(body),
                Map.class).getBody();
    }

    @SuppressWarnings("unchecked")
    public String associationsURI(EnrollmentRequest enrollmentRequest) {
        Map<String, String> results = restTemplate.postForEntity(
                this.serviceRegistryBaseURL + "/api/associations-uri",
                new HttpEntity<>(Collections.singletonMap("homeInstitution", enrollmentRequest.getHomeInstitution())),
                Map.class).getBody();
        return results.get("associationsURI");
    }

    @SuppressWarnings("unchecked")
    public String personsURI(EnrollmentRequest enrollmentRequest) {
        Map<String, String> results = restTemplate.postForEntity(
                this.serviceRegistryBaseURL + "/api/persons-uri",
                new HttpEntity<>(Collections.singletonMap("homeInstitution", enrollmentRequest.getHomeInstitution())),
                Map.class).getBody();
        return results.get("personsURI");
    }

    public String getServiceRegistryBaseURL() {
        return serviceRegistryBaseURL;
    }

    /*
     * Hands the generated leerovereenkomst PDF to the broker, which mails it to the student through
     * its own SMTP-server.
     */
    public void sendCustomAgreementMail(String referentienummer, String to, String studentNaam, String moduleNaam, byte[] pdf) {
        MultiValueMap<String, Object> body = new LinkedMultiValueMap<>();
        body.add("pdf", new ByteArrayResource(pdf) {
            @Override
            public String getFilename() {
                return String.format("leerovereenkomst-%s.pdf", referentienummer);
            }
        });
        body.add("to", to);
        body.add("referentienummer", referentienummer);
        if (studentNaam != null) {
            body.add("studentNaam", studentNaam);
        }
        if (moduleNaam != null) {
            body.add("moduleNaam", moduleNaam);
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.MULTIPART_FORM_DATA);
        headers.setBasicAuth(brokerMailUser, brokerMailPassword);
        restTemplate.postForEntity(this.serviceRegistryBaseURL + "/api/broker/custom-agreement-mail",
                new HttpEntity<>(body, headers), Void.class);
    }
}
