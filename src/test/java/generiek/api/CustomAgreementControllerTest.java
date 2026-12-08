package generiek.api;

import generiek.AbstractIntegrationTest;
import generiek.WireMockExtension;
import generiek.model.EnrollmentRequest;
import generiek.model.StudentDetails;
import generiek.repository.StudentDetailsRepository;
import com.github.tomakehurst.wiremock.client.BasicCredentials;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;

import java.io.IOException;
import java.time.Instant;
import java.util.UUID;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

public class CustomAgreementControllerTest extends AbstractIntegrationTest {

    @RegisterExtension
    WireMockExtension mockServer = new WireMockExtension(8081);

    @Autowired
    private StudentDetailsRepository studentDetailsRepository;

    /*
     * The person endpoint's "email" (vandamme.mcw@universiteitvanharderwijk.nl, see data/person.json)
     * must be ignored in favour of the email the student explicitly filled in through the
     * student-details form - that override is what CustomAgreementController.resolvedValue already
     * guarantees for the PDF content, and must hold for where the PDF gets handed off to the broker
     * for mailing as well. Generiek no longer mails this itself - it posts the PDF to the broker's
     * /api/broker/custom-agreement-mail (see ServiceRegistry.sendCustomAgreementMail), which has the
     * real production SMTP relay configured.
     */
    @Test
    void postsTheGeneratedCustomAgreementToTheBrokerForMailing() throws Exception {
        stubFor(get(urlPathMatching("/person")).willReturn(aResponse()
                .withHeader("Content-Type", "application/json")
                .withBody(readFile("data/person.json"))));
        stubFor(post(urlPathMatching("/api/broker/custom-agreement-mail")).willReturn(aResponse()
                .withStatus(HttpStatus.OK.value())));

        EnrollmentRequest enrollmentRequest = new EnrollmentRequest();
        enrollmentRequest.setIdentifier(UUID.randomUUID().toString());
        enrollmentRequest.setPersonURI("http://localhost:8081/person");
        enrollmentRequest.setPersonAuth("HEADER");
        enrollmentRequest.setHomeInstitution("schac.home");
        enrollmentRequest.setScope("write");
        enrollmentRequest.setAccessToken("access-token");
        enrollmentRequest.setCreated(Instant.now());
        enrollmentRequest = enrollmentRepository.save(enrollmentRequest);

        StudentDetails studentDetails = new StudentDetails(enrollmentRequest);
        studentDetails.setNaam("Maartje van Damme");
        studentDetails.setEmail("maartje.van.damme@example.com");
        studentDetailsRepository.save(studentDetails);

        given()
                .when()
                .queryParam("correlationID", enrollmentRequest.getIdentifier())
                .get("/api/leerovereenkomst")
                .then()
                .statusCode(200)
                .contentType("application/pdf");

        verify(postRequestedFor(urlPathMatching("/api/broker/custom-agreement-mail"))
                .withRequestBody(containing("maartje.van.damme@example.com"))
                .withRequestBody(containing("Maartje van Damme"))
                .withRequestBody(containing(enrollmentRequest.getIdentifier()))
                .withBasicAuth(new BasicCredentials("intekenontvanger", "secret")));
    }

    @Test
    void doesNotPostToTheBrokerWhenNoStudentEmailIsKnown() throws IOException {
        stubFor(get(urlPathMatching("/person")).willReturn(aResponse()
                .withHeader("Content-Type", "application/json")
                .withBody("{}")));

        EnrollmentRequest enrollmentRequest = new EnrollmentRequest();
        enrollmentRequest.setIdentifier(UUID.randomUUID().toString());
        enrollmentRequest.setPersonURI("http://localhost:8081/person");
        enrollmentRequest.setPersonAuth("HEADER");
        enrollmentRequest.setHomeInstitution("schac.home");
        enrollmentRequest.setScope("write");
        enrollmentRequest.setAccessToken("access-token");
        enrollmentRequest.setCreated(Instant.now());
        enrollmentRequest = enrollmentRepository.save(enrollmentRequest);

        given()
                .when()
                .queryParam("correlationID", enrollmentRequest.getIdentifier())
                .get("/api/leerovereenkomst")
                .then()
                .statusCode(200)
                .contentType("application/pdf");

        assertEquals(0, mockServer.findAll(postRequestedFor(urlPathMatching("/api/broker/custom-agreement-mail"))).size());
    }

    private String readFile(String path) throws IOException {
        return IOUtils.toString(new ClassPathResource(path).getInputStream());
    }

}
