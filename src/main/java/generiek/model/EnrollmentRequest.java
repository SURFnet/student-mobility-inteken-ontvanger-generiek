package generiek.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

import javax.persistence.*;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.Serializable;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

@Entity(name = "enrollment_requests")
@NoArgsConstructor
@Getter
@Setter
@Schema(description = "Information required to initiate an enrollment request between institutions")
public class EnrollmentRequest implements Serializable {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column
    @Schema(description = "The unique identifier (Correlation ID) for this request",
            example = "550e8400-e29b-41d4-a716-446655440000")
    private String identifier;

    @Column(name = "person_uri")
    @Schema(description = "The URI of the person at the home institution",
            example = "https://home.inst.nl/api/persons/123", required = true)
    private String personURI;

    @Column(name = "home_institution")
    @Schema(description = "The home institution identifier",
            example = "university-of-applied-sciences", required = true)
    private String homeInstitution;

    @Column(name = "person_auth")
    @Schema(description = "The authentication method used for the person URI",
            allowableValues = {"HEADER", "FORM"}, example = "HEADER")
    private String personAuth;

    @OneToMany(mappedBy = "enrollmentRequest", orphanRemoval = true, fetch = FetchType.EAGER)
    @JsonIgnore
    private Set<Association> associations = new HashSet<>();

    @Column
    private String eduid;

    @Column
    private String accessToken;

    @Column
    private String refreshToken;

    @Column
    @Schema(description = "The OIDC scope requested for authorization",
            example = "openid profile email", required = true)
    private String scope;

    @Column
    private Instant created;

    /*
     * The following fields are not persisted on this entity. They are supplied by the broker (which is
     * the only party that has the offering / institution data) at /api/enrollment time, round-tripped
     * through the OIDC "state" parameter (see (de)serializeToBase64 below) and - once the enrollment
     * request has actually been saved in redirect() - persisted onto a related CustomAgreementDetails
     * row so the customAgreement PDF can be generated later without the broker having to call back in.
     */
    @Transient
    private String moduleNaam;

    @Transient
    private String moduleCode;

    @Transient
    private String moduleLink;

    @Transient
    @DateTimeFormat(iso = DateTimeFormat.ISO.DATE)
    private LocalDate onderwijsperiodeStart;

    @Transient
    @DateTimeFormat(iso = DateTimeFormat.ISO.DATE)
    private LocalDate onderwijsperiodeEind;

    @Transient
    private String thuisinstellingNaam;

    @Transient
    private String gastinstellingNaam;

    @Transient
    private String faculteit;

    @Transient
    private String beschrijving;

    @Transient
    private String toetsing;

    @Transient
    private String ingangseisen;

    @Transient
    private String onderwijsvorm;

    @Transient
    private Double aantalEc;

    @Transient
    @DateTimeFormat(iso = DateTimeFormat.ISO.DATE)
    private LocalDate gastinstellingDeadline;

    // Guest institution's organization address, carried through for later implementation
    // (not yet persisted onto CustomAgreementDetails or rendered on the PDF).
    @Transient
    private String addressType;

    @Transient
    private String street;

    @Transient
    private String streetNumber;

    @Transient
    private String postalCode;

    @Transient
    private String city;

    @Transient
    private String countryCode;

    // Set explicitly by the broker's /api/broker/manual-enrolment hand-off (never inferred from
    // whether the other custom-agreement fields happen to be non-blank - see saveCustomAgreementDetails).
    @Transient
    private boolean manualEnrolment;

    public EnrollmentRequest(EnrollmentRequest enrollmentRequest) {
        validate(enrollmentRequest);
        this.personURI = enrollmentRequest.personURI;
        this.personAuth = enrollmentRequest.personAuth;
        this.homeInstitution = enrollmentRequest.homeInstitution;
        this.scope = enrollmentRequest.scope;
        this.moduleNaam = enrollmentRequest.moduleNaam;
        this.moduleCode = enrollmentRequest.moduleCode;
        this.moduleLink = enrollmentRequest.moduleLink;
        this.onderwijsperiodeStart = enrollmentRequest.onderwijsperiodeStart;
        this.onderwijsperiodeEind = enrollmentRequest.onderwijsperiodeEind;
        this.thuisinstellingNaam = enrollmentRequest.thuisinstellingNaam;
        this.gastinstellingNaam = enrollmentRequest.gastinstellingNaam;
        this.faculteit = enrollmentRequest.faculteit;
        this.beschrijving = enrollmentRequest.beschrijving;
        this.toetsing = enrollmentRequest.toetsing;
        this.ingangseisen = enrollmentRequest.ingangseisen;
        this.onderwijsvorm = enrollmentRequest.onderwijsvorm;
        this.aantalEc = enrollmentRequest.aantalEc;
        this.gastinstellingDeadline = enrollmentRequest.gastinstellingDeadline;
        this.addressType = enrollmentRequest.addressType;
        this.street = enrollmentRequest.street;
        this.streetNumber = enrollmentRequest.streetNumber;
        this.postalCode = enrollmentRequest.postalCode;
        this.city = enrollmentRequest.city;
        this.countryCode = enrollmentRequest.countryCode;
        this.manualEnrolment = enrollmentRequest.manualEnrolment;
        this.setIdentifier(UUID.randomUUID().toString());
        this.setCreated(Instant.now());
    }

    private void validate(EnrollmentRequest enrollmentRequest) {
        Assert.notNull(enrollmentRequest.personURI, "personURI is required");
        Assert.notNull(enrollmentRequest.personAuth, "personAuth is required");
        Assert.notNull(enrollmentRequest.homeInstitution, "homeInstitution is required");
        Assert.notNull(enrollmentRequest.scope, "scope is required");
    }

    public String serializeToBase64(ObjectMapper objectMapper) throws IOException {
        Map<String, String> result = new HashMap<>();
        result.put("a", this.personAuth);
        result.put("h", this.homeInstitution);
        result.put("p", this.personURI);
        result.put("s", this.scope);
        putIfHasText(result, "mn", this.moduleNaam);
        putIfHasText(result, "mc", this.moduleCode);
        putIfHasText(result, "ml", this.moduleLink);
        putIfHasText(result, "os", this.onderwijsperiodeStart == null ? null : this.onderwijsperiodeStart.toString());
        putIfHasText(result, "oe", this.onderwijsperiodeEind == null ? null : this.onderwijsperiodeEind.toString());
        putIfHasText(result, "tn", this.thuisinstellingNaam);
        putIfHasText(result, "gn", this.gastinstellingNaam);
        putIfHasText(result, "fc", this.faculteit);
        putIfHasText(result, "bs", this.beschrijving);
        putIfHasText(result, "ts", this.toetsing);
        putIfHasText(result, "ie", this.ingangseisen);
        putIfHasText(result, "ov", this.onderwijsvorm);
        putIfHasText(result, "ec", this.aantalEc == null ? null : String.valueOf(this.aantalEc));
        putIfHasText(result, "gd", this.gastinstellingDeadline == null ? null : this.gastinstellingDeadline.toString());
        putIfHasText(result, "at", this.addressType);
        putIfHasText(result, "sr", this.street);
        putIfHasText(result, "sn", this.streetNumber);
        putIfHasText(result, "pc", this.postalCode);
        putIfHasText(result, "ci", this.city);
        putIfHasText(result, "cc", this.countryCode);
        result.put("mf", String.valueOf(this.manualEnrolment));
        byte[] bytes = objectMapper.writeValueAsBytes(result);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        GZIPOutputStream gout = new GZIPOutputStream(bos);
        gout.write(bytes);
        gout.finish();
        //Avoid decoding / encoding as URL parameter problems
        return new String(org.apache.commons.codec.binary.Base64.encodeBase64(bos.toByteArray(), false, true));
    }

    public String toString() {
        return "EnrollmentRequest(id=" + this.getId() +
                ", identifier=" + this.getIdentifier() +
                ", personURI=" + this.getPersonURI() +
                ", homeInstitution=" + this.getHomeInstitution() +
                ", personAuth=" + this.getPersonAuth() +
                ", associations=" + this.getAssociations() +
                ", eduid=" + this.getEduid() +
                ", accessToken=" + StringUtils.hasText(this.getAccessToken()) +
                ", refreshToken=" + StringUtils.hasText(this.getRefreshToken()) +
                ", scope=" + this.getScope() +
                ", created=" + this.getCreated() + ")";
    }

    @SuppressWarnings("unchecked")
    public static EnrollmentRequest serializeFromBase64(ObjectMapper objectMapper,
                                                        String base64) throws IOException {
        byte[] decoded = org.apache.commons.codec.binary.Base64.decodeBase64(base64);
        //Equal or more than 42 KB is considered a gzip bomb attack
        if (decoded.length / 1024 >= 42) {
            throw new IllegalArgumentException("GZip bomb detected");
        }
        ByteArrayInputStream bis = new ByteArrayInputStream(decoded);
        GZIPInputStream gin = new GZIPInputStream(bis);

        Map<String, String> map = objectMapper.readValue(gin, Map.class);

        EnrollmentRequest enrollmentRequest = new EnrollmentRequest();
        enrollmentRequest.setPersonAuth(map.get("a"));
        enrollmentRequest.setHomeInstitution(map.get("h"));
        enrollmentRequest.setPersonURI(map.get("p"));
        enrollmentRequest.setScope(map.get("s"));
        enrollmentRequest.setModuleNaam(map.get("mn"));
        enrollmentRequest.setModuleCode(map.get("mc"));
        enrollmentRequest.setModuleLink(map.get("ml"));
        enrollmentRequest.setOnderwijsperiodeStart(map.get("os") == null ? null : LocalDate.parse(map.get("os")));
        enrollmentRequest.setOnderwijsperiodeEind(map.get("oe") == null ? null : LocalDate.parse(map.get("oe")));
        enrollmentRequest.setThuisinstellingNaam(map.get("tn"));
        enrollmentRequest.setGastinstellingNaam(map.get("gn"));
        enrollmentRequest.setFaculteit(map.get("fc"));
        enrollmentRequest.setBeschrijving(map.get("bs"));
        enrollmentRequest.setToetsing(map.get("ts"));
        enrollmentRequest.setIngangseisen(map.get("ie"));
        enrollmentRequest.setOnderwijsvorm(map.get("ov"));
        enrollmentRequest.setAantalEc(map.get("ec") == null ? null : Double.valueOf(map.get("ec")));
        enrollmentRequest.setGastinstellingDeadline(map.get("gd") == null ? null : LocalDate.parse(map.get("gd")));
        enrollmentRequest.setAddressType(map.get("at"));
        enrollmentRequest.setStreet(map.get("sr"));
        enrollmentRequest.setStreetNumber(map.get("sn"));
        enrollmentRequest.setPostalCode(map.get("pc"));
        enrollmentRequest.setCity(map.get("ci"));
        enrollmentRequest.setCountryCode(map.get("cc"));
        enrollmentRequest.setManualEnrolment(Boolean.parseBoolean(map.get("mf")));
        enrollmentRequest.setIdentifier(UUID.randomUUID().toString());
        enrollmentRequest.setCreated(Instant.now());

        enrollmentRequest.validate(enrollmentRequest);

        return enrollmentRequest;
    }

    private static void putIfHasText(Map<String, String> map, String key, String value) {
        if (StringUtils.hasText(value)) {
            map.put(key, value);
        }
    }

}
