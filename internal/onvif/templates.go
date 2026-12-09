package onvif

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
)

func esc(s string) string {
	return html.EscapeString(s)
}

func soapEnvelope(body string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:tds="http://www.onvif.org/ver10/device/wsdl"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tev="http://www.onvif.org/ver10/events/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema"
            xmlns:ter="http://www.onvif.org/ver10/error">
  <s:Body>%s</s:Body>
</s:Envelope>`, body)
}

func BuildSOAPFault(subcode, reason string) string {
	return soapEnvelope(fmt.Sprintf(`
    <s:Fault>
      <s:Code>
        <s:Value>s:Sender</s:Value>
        <s:Subcode>
          <s:Value>%s</s:Value>
        </s:Subcode>
      </s:Code>
      <s:Reason>
        <s:Text xml:lang="en">%s</s:Text>
      </s:Reason>
    </s:Fault>`, esc(subcode), esc(reason)))
}

func BuildGetSystemDateAndTimeResponse(now time.Time) string {
	u := now.UTC()
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetSystemDateAndTimeResponse>
      <tds:SystemDateAndTime>
        <tt:DateTimeType>NTP</tt:DateTimeType>
        <tt:DaylightSavings>false</tt:DaylightSavings>
        <tt:TimeZone>
          <tt:TZ>UTC0</tt:TZ>
        </tt:TimeZone>
        <tt:UTCDateTime>
          <tt:Time>
            <tt:Hour>%d</tt:Hour>
            <tt:Minute>%d</tt:Minute>
            <tt:Second>%d</tt:Second>
          </tt:Time>
          <tt:Date>
            <tt:Year>%d</tt:Year>
            <tt:Month>%d</tt:Month>
            <tt:Day>%d</tt:Day>
          </tt:Date>
        </tt:UTCDateTime>
      </tds:SystemDateAndTime>
    </tds:GetSystemDateAndTimeResponse>`,
		u.Hour(), u.Minute(), u.Second(),
		u.Year(), int(u.Month()), u.Day(),
	))
}

func BuildGetCapabilitiesResponse(baseURL string) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetCapabilitiesResponse>
      <tds:Capabilities>
        <tt:Device>
          <tt:XAddr>%s/onvif/device_service</tt:XAddr>
          <tt:Network>
            <tt:IPFilter>false</tt:IPFilter>
            <tt:ZeroConfiguration>false</tt:ZeroConfiguration>
            <tt:IPVersion6>false</tt:IPVersion6>
            <tt:DynDNS>false</tt:DynDNS>
          </tt:Network>
          <tt:System>
            <tt:DiscoveryResolve>false</tt:DiscoveryResolve>
            <tt:DiscoveryBye>true</tt:DiscoveryBye>
            <tt:RemoteDiscovery>false</tt:RemoteDiscovery>
            <tt:SystemBackup>false</tt:SystemBackup>
            <tt:SystemLogging>false</tt:SystemLogging>
            <tt:FirmwareUpgrade>false</tt:FirmwareUpgrade>
            <tt:SupportedVersions>
              <tt:Major>2</tt:Major>
              <tt:Minor>60</tt:Minor>
            </tt:SupportedVersions>
          </tt:System>
          <tt:Security>
            <tt:TLS1.1>false</tt:TLS1.1>
            <tt:TLS1.2>false</tt:TLS1.2>
            <tt:OnboardKeyGeneration>false</tt:OnboardKeyGeneration>
            <tt:AccessPolicyConfig>false</tt:AccessPolicyConfig>
            <tt:X.509Token>false</tt:X.509Token>
            <tt:SAMLToken>false</tt:SAMLToken>
            <tt:KerberosToken>false</tt:KerberosToken>
            <tt:RELToken>false</tt:RELToken>
          </tt:Security>
        </tt:Device>
        <tt:Events>
          <tt:XAddr>%s/onvif/event_service</tt:XAddr>
          <tt:WSSubscriptionPolicySupport>false</tt:WSSubscriptionPolicySupport>
          <tt:WSPullPointSupport>false</tt:WSPullPointSupport>
          <tt:WSPausableSubscriptionManagerInterfaceSupport>false</tt:WSPausableSubscriptionManagerInterfaceSupport>
        </tt:Events>
        <tt:Media>
          <tt:XAddr>%s/onvif/media_service</tt:XAddr>
          <tt:StreamingCapabilities>
            <tt:RTPMulticast>false</tt:RTPMulticast>
            <tt:RTP_TCP>true</tt:RTP_TCP>
            <tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>
          </tt:StreamingCapabilities>
        </tt:Media>
      </tds:Capabilities>
    </tds:GetCapabilitiesResponse>`, esc(baseURL), esc(baseURL), esc(baseURL)))
}

func BuildGetServicesResponse(baseURL string) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetServicesResponse>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/device_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/media_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/events/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/event_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
    </tds:GetServicesResponse>`, esc(baseURL), esc(baseURL), esc(baseURL)))
}

func BuildGetDeviceInformationResponse(cam config.Camera) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetDeviceInformationResponse>
      <tds:Manufacturer>%s</tds:Manufacturer>
      <tds:Model>%s</tds:Model>
      <tds:FirmwareVersion>%s</tds:FirmwareVersion>
      <tds:SerialNumber>%s</tds:SerialNumber>
      <tds:HardwareId>%s</tds:HardwareId>
    </tds:GetDeviceInformationResponse>`,
		esc(cam.Manufacturer),
		esc(cam.Model),
		esc(cam.FirmwareVersion),
		esc(cam.SerialNumber),
		esc(cam.UUID),
	))
}

func BuildGetNetworkInterfacesResponse(ep netmgr.CameraEndpoint) string {
	ifName := ep.Interface
	if ifName == "" {
		ifName = "eth0"
	}
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetNetworkInterfacesResponse>
      <tds:NetworkInterfaces token="%s">
        <tt:Enabled>true</tt:Enabled>
        <tt:Info>
          <tt:Name>%s</tt:Name>
          <tt:HwAddress>%s</tt:HwAddress>
          <tt:MTU>1500</tt:MTU>
        </tt:Info>
        <tt:IPv4>
          <tt:Enabled>true</tt:Enabled>
          <tt:Config>
            <tt:Manual>
              <tt:Address>%s</tt:Address>
              <tt:PrefixLength>24</tt:PrefixLength>
            </tt:Manual>
            <tt:DHCP>false</tt:DHCP>
          </tt:Config>
        </tt:IPv4>
      </tds:NetworkInterfaces>
    </tds:GetNetworkInterfacesResponse>`, esc(ifName), esc(ifName), esc(ep.VirtualMAC), esc(ep.AdvertiseIP)))
}

func BuildGetScopesResponse(cam config.Camera, ep netmgr.CameraEndpoint) string {
	scopes := CameraScopes(cam, ep)
	var sb strings.Builder
	sb.WriteString("<tds:GetScopesResponse>")
	for _, sc := range scopes {
		sb.WriteString(fmt.Sprintf(`
      <tds:Scopes>
        <tt:ScopeDef>Fixed</tt:ScopeDef>
        <tt:ScopeItem>%s</tt:ScopeItem>
      </tds:Scopes>`, esc(sc)))
	}
	sb.WriteString("</tds:GetScopesResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetHostnameResponse(cam config.Camera) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetHostnameResponse>
      <tds:HostnameInformation>
        <tt:FromDHCP>false</tt:FromDHCP>
        <tt:Name>%s</tt:Name>
      </tds:HostnameInformation>
    </tds:GetHostnameResponse>`, esc(cam.Slug)))
}

func BuildGetDNSResponse() string {
	return soapEnvelope(`
    <tds:GetDNSResponse>
      <tds:DNSInformation>
        <tt:FromDHCP>true</tt:FromDHCP>
      </tds:DNSInformation>
    </tds:GetDNSResponse>`)
}

func BuildGetNetworkProtocolsResponse(ep netmgr.CameraEndpoint) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetNetworkProtocolsResponse>
      <tds:NetworkProtocols>
        <tt:Name>HTTP</tt:Name>
        <tt:Enabled>true</tt:Enabled>
        <tt:Port>%d</tt:Port>
      </tds:NetworkProtocols>
      <tds:NetworkProtocols>
        <tt:Name>RTSP</tt:Name>
        <tt:Enabled>true</tt:Enabled>
        <tt:Port>%d</tt:Port>
      </tds:NetworkProtocols>
    </tds:GetNetworkProtocolsResponse>`, ep.ONVIFPort, ep.RTSPPort))
}

func BuildGetDiscoveryModeResponse(discoverable bool) string {
	mode := "Discoverable"
	if !discoverable {
		mode = "NonDiscoverable"
	}
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetDiscoveryModeResponse>
      <tds:DiscoveryMode>%s</tds:DiscoveryMode>
    </tds:GetDiscoveryModeResponse>`, mode))
}

// HasSubProfile reports whether a secondary low-resolution profile_2 is available
// (either from an explicit SubStreamURL or derived from MainStreamURL).
func HasSubProfile(cam config.Camera) bool {
	return strings.TrimSpace(cam.SubStreamURL) != "" || strings.TrimSpace(cam.MainStreamURL) != ""
}

func profileAudioConfig(cam config.Camera, isSub bool) (encoding string, bitrate int, sampleRate int) {
	if !isSub && cam.CodecMode != config.CodecTranscodeH264 && cam.Provider == "wyze" {
		return "G711", 64, 8000
	}
	if isSub && strings.TrimSpace(cam.SubStreamURL) != "" && cam.CodecMode != config.CodecTranscodeH264 && cam.Provider == "wyze" {
		return "G711", 64, 8000
	}
	return "AAC", 64, 16000
}

func profileGovLength(cam config.Camera, isSub bool, fps int) int {
	if cam.CodecMode == config.CodecTranscodeH264 || (isSub && strings.TrimSpace(cam.SubStreamURL) == "") {
		return 30
	}
	return fps
}

func mainDimensions(cam config.Camera) (int, int) {
	w, h := cam.Width, cam.Height
	if w <= 0 {
		w = 1920
	}
	if h <= 0 {
		h = 1080
	}
	if cam.CodecMode == config.CodecTranscodeH264 && h > 1080 {
		w = ((w * 1080 / h) + 1) &^ 1
		if w < 160 {
			w = 160
		}
		h = 1080
	}
	return w, h
}

func subDimensions(cam config.Camera) (int, int) {
	sw, sh := cam.SubWidth, cam.SubHeight
	if sw > 0 && sh > 0 {
		return sw, sh
	}
	mw, mh := mainDimensions(cam)
	sh = 360
	sw = ((mw * sh / mh) + 1) &^ 1
	if sw < 160 {
		sw = 160
	}
	return sw, sh
}

func profileVideoBitrate(cam config.Camera, isSub bool) int {
	if isSub {
		if cam.CodecMode == config.CodecTranscodeH264 || strings.TrimSpace(cam.SubStreamURL) == "" {
			return 512
		}
		return 768
	}
	if cam.CodecMode == config.CodecTranscodeH264 {
		return 2500
	}
	return 4096
}

func profileXML(cam config.Camera, token, name string, w, h, bitrate int, isSub bool) string {
	audioBlock := ""
	if cam.AudioEnabled {
		audioEncToken := "audio_enc_1"
		if isSub {
			audioEncToken = "audio_enc_2"
		}
		audEnc, audBitrate, audSampleRate := profileAudioConfig(cam, isSub)
		audioBlock = fmt.Sprintf(`
        <tt:AudioSourceConfiguration token="audio_src_1">
          <tt:Name>AudioSourceConfig</tt:Name>
          <tt:UseCount>2</tt:UseCount>
          <tt:SourceToken>audio_1</tt:SourceToken>
        </tt:AudioSourceConfiguration>
        <tt:AudioEncoderConfiguration token="%s">
          <tt:Name>AudioEncoderConfig</tt:Name>
          <tt:UseCount>2</tt:UseCount>
          <tt:Encoding>%s</tt:Encoding>
          <tt:Bitrate>%d</tt:Bitrate>
          <tt:SampleRate>%d</tt:SampleRate>
        </tt:AudioEncoderConfiguration>`, audioEncToken, esc(audEnc), audBitrate, audSampleRate)
	}

	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	govLen := profileGovLength(cam, isSub, fps)

	return fmt.Sprintf(`
      <trt:Profiles token="%s" fixed="true">
        <tt:Name>%s</tt:Name>
        <tt:VideoSourceConfiguration token="video_src_1">
          <tt:Name>VideoSourceConfig</tt:Name>
          <tt:UseCount>2</tt:UseCount>
          <tt:SourceToken>video_1</tt:SourceToken>
          <tt:Bounds x="0" y="0" width="%d" height="%d"/>
        </tt:VideoSourceConfiguration>
        <tt:VideoEncoderConfiguration token="video_enc_%s">
          <tt:Name>%s</tt:Name>
          <tt:UseCount>1</tt:UseCount>
          <tt:Encoding>H264</tt:Encoding>
          <tt:Resolution>
            <tt:Width>%d</tt:Width>
            <tt:Height>%d</tt:Height>
          </tt:Resolution>
          <tt:Quality>5</tt:Quality>
          <tt:RateControl>
            <tt:FrameRateLimit>%d</tt:FrameRateLimit>
            <tt:EncodingInterval>1</tt:EncodingInterval>
            <tt:BitrateLimit>%d</tt:BitrateLimit>
          </tt:RateControl>
          <tt:H264>
            <tt:GovLength>%d</tt:GovLength>
            <tt:H264Profile>Main</tt:H264Profile>
          </tt:H264>
          <tt:SessionTimeout>PT60S</tt:SessionTimeout>
        </tt:VideoEncoderConfiguration>%s
      </trt:Profiles>`,
		esc(token), esc(name), cam.Width, cam.Height, esc(token), esc(name+"_H264"),
		w, h, fps, bitrate, govLen, audioBlock,
	)
}

func BuildGetProfilesResponse(cam config.Camera) string {
	mw, mh := mainDimensions(cam)
	var sb strings.Builder
	sb.WriteString("<trt:GetProfilesResponse>")
	sb.WriteString(profileXML(cam, "profile_1", "MainStream", mw, mh, profileVideoBitrate(cam, false), false))
	if HasSubProfile(cam) {
		sw, sh := subDimensions(cam)
		sb.WriteString(profileXML(cam, "profile_2", "SubStream", sw, sh, profileVideoBitrate(cam, true), true))
	}
	sb.WriteString("</trt:GetProfilesResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetProfileResponse(cam config.Camera, token string) (string, bool) {
	mw, mh := mainDimensions(cam)
	switch token {
	case "", "profile_1":
		inner := strings.ReplaceAll(profileXML(cam, "profile_1", "MainStream", mw, mh, profileVideoBitrate(cam, false), false), "<trt:Profiles", "<trt:Profile")
		inner = strings.ReplaceAll(inner, "</trt:Profiles>", "</trt:Profile>")
		return soapEnvelope("<trt:GetProfileResponse>" + inner + "</trt:GetProfileResponse>"), true
	case "profile_2":
		if !HasSubProfile(cam) {
			return "", false
		}
		sw, sh := subDimensions(cam)
		inner := strings.ReplaceAll(profileXML(cam, "profile_2", "SubStream", sw, sh, profileVideoBitrate(cam, true), true), "<trt:Profiles", "<trt:Profile")
		inner = strings.ReplaceAll(inner, "</trt:Profiles>", "</trt:Profile>")
		return soapEnvelope("<trt:GetProfileResponse>" + inner + "</trt:GetProfileResponse>"), true
	default:
		return "", false
	}
}

func BuildGetVideoSourcesResponse(cam config.Camera) string {
	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourcesResponse>
      <trt:VideoSources token="video_1">
        <tt:Framerate>%d</tt:Framerate>
        <tt:Resolution>
          <tt:Width>%d</tt:Width>
          <tt:Height>%d</tt:Height>
        </tt:Resolution>
      </trt:VideoSources>
    </trt:GetVideoSourcesResponse>`, fps, cam.Width, cam.Height))
}

func BuildGetVideoSourceConfigurationsResponse(cam config.Camera) string {
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourceConfigurationsResponse>
      <trt:Configurations token="video_src_1">
        <tt:Name>VideoSourceConfig</tt:Name>
        <tt:UseCount>2</tt:UseCount>
        <tt:SourceToken>video_1</tt:SourceToken>
        <tt:Bounds x="0" y="0" width="%d" height="%d"/>
      </trt:Configurations>
    </trt:GetVideoSourceConfigurationsResponse>`, cam.Width, cam.Height))
}

func BuildGetVideoEncoderConfigurationsResponse(cam config.Camera) string {
	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	mw, mh := mainDimensions(cam)
	var sb strings.Builder
	sb.WriteString("<trt:GetVideoEncoderConfigurationsResponse>")
	sb.WriteString(fmt.Sprintf(`
      <trt:Configurations token="video_enc_profile_1">
        <tt:Name>MainStream_H264</tt:Name>
        <tt:UseCount>1</tt:UseCount>
        <tt:Encoding>H264</tt:Encoding>
        <tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution>
        <tt:Quality>5</tt:Quality>
        <tt:RateControl>
          <tt:FrameRateLimit>%d</tt:FrameRateLimit>
          <tt:EncodingInterval>1</tt:EncodingInterval>
          <tt:BitrateLimit>%d</tt:BitrateLimit>
        </tt:RateControl>
        <tt:H264><tt:GovLength>%d</tt:GovLength><tt:H264Profile>Main</tt:H264Profile></tt:H264>
        <tt:SessionTimeout>PT60S</tt:SessionTimeout>
      </trt:Configurations>`, mw, mh, fps, profileVideoBitrate(cam, false), profileGovLength(cam, false, fps)))
	if HasSubProfile(cam) {
		sw, sh := subDimensions(cam)
		sb.WriteString(fmt.Sprintf(`
      <trt:Configurations token="video_enc_profile_2">
        <tt:Name>SubStream_H264</tt:Name>
        <tt:UseCount>1</tt:UseCount>
        <tt:Encoding>H264</tt:Encoding>
        <tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution>
        <tt:Quality>5</tt:Quality>
        <tt:RateControl>
          <tt:FrameRateLimit>%d</tt:FrameRateLimit>
          <tt:EncodingInterval>1</tt:EncodingInterval>
          <tt:BitrateLimit>%d</tt:BitrateLimit>
        </tt:RateControl>
        <tt:H264><tt:GovLength>%d</tt:GovLength><tt:H264Profile>Main</tt:H264Profile></tt:H264>
        <tt:SessionTimeout>PT60S</tt:SessionTimeout>
      </trt:Configurations>`, sw, sh, fps, profileVideoBitrate(cam, true), profileGovLength(cam, true, fps)))
	}
	sb.WriteString("</trt:GetVideoEncoderConfigurationsResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetVideoEncoderConfigurationOptionsResponse(cam config.Camera) string {
	mw, mh := mainDimensions(cam)
	sw, sh := subDimensions(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoEncoderConfigurationOptionsResponse>
      <trt:Options>
        <tt:QualityRange><tt:Min>1</tt:Min><tt:Max>10</tt:Max></tt:QualityRange>
        <tt:H264>
          <tt:ResolutionsAvailable><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:ResolutionsAvailable>
          <tt:ResolutionsAvailable><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:ResolutionsAvailable>
          <tt:GovLengthRange><tt:Min>1</tt:Min><tt:Max>120</tt:Max></tt:GovLengthRange>
          <tt:FrameRateRange><tt:Min>1</tt:Min><tt:Max>30</tt:Max></tt:FrameRateRange>
          <tt:EncodingIntervalRange><tt:Min>1</tt:Min><tt:Max>1</tt:Max></tt:EncodingIntervalRange>
          <tt:H264ProfilesSupported>Main</tt:H264ProfilesSupported>
          <tt:H264ProfilesSupported>High</tt:H264ProfilesSupported>
        </tt:H264>
      </trt:Options>
    </trt:GetVideoEncoderConfigurationOptionsResponse>`, mw, mh, sw, sh))
}

func BuildGetAudioSourcesResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioSourcesResponse/>`)
	}
	return soapEnvelope(`
    <trt:GetAudioSourcesResponse>
      <trt:AudioSources token="audio_1">
        <tt:Channels>1</tt:Channels>
      </trt:AudioSources>
    </trt:GetAudioSourcesResponse>`)
}

func BuildGetAudioEncoderConfigurationsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioEncoderConfigurationsResponse/>`)
	}
	mainEnc, mainBitrate, mainRate := profileAudioConfig(cam, false)
	var sb strings.Builder
	sb.WriteString("<trt:GetAudioEncoderConfigurationsResponse>")
	sb.WriteString(fmt.Sprintf(`
      <trt:Configurations token="audio_enc_1">
        <tt:Name>AudioEncoderConfig</tt:Name>
        <tt:UseCount>2</tt:UseCount>
        <tt:Encoding>%s</tt:Encoding>
        <tt:Bitrate>%d</tt:Bitrate>
        <tt:SampleRate>%d</tt:SampleRate>
      </trt:Configurations>`, esc(mainEnc), mainBitrate, mainRate))
	if HasSubProfile(cam) {
		subEnc, subBitrate, subRate := profileAudioConfig(cam, true)
		if subEnc != mainEnc || subRate != mainRate {
			sb.WriteString(fmt.Sprintf(`
      <trt:Configurations token="audio_enc_2">
        <tt:Name>SubAudioEncoderConfig</tt:Name>
        <tt:UseCount>1</tt:UseCount>
        <tt:Encoding>%s</tt:Encoding>
        <tt:Bitrate>%d</tt:Bitrate>
        <tt:SampleRate>%d</tt:SampleRate>
      </trt:Configurations>`, esc(subEnc), subBitrate, subRate))
		}
	}
	sb.WriteString("</trt:GetAudioEncoderConfigurationsResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetStreamUriResponse(rtspURI string) string {
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetStreamUriResponse>
      <trt:MediaUri>
        <tt:Uri>%s</tt:Uri>
        <tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>
        <tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>
        <tt:Timeout>PT60S</tt:Timeout>
      </trt:MediaUri>
    </trt:GetStreamUriResponse>`, esc(rtspURI)))
}

func BuildGetSnapshotUriResponse(snapURI string) string {
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetSnapshotUriResponse>
      <trt:MediaUri>
        <tt:Uri>%s</tt:Uri>
        <tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>
        <tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>
        <tt:Timeout>PT60S</tt:Timeout>
      </trt:MediaUri>
    </trt:GetSnapshotUriResponse>`, esc(snapURI)))
}

func BuildGetEventPropertiesResponse() string {
	return soapEnvelope(`
    <tev:GetEventPropertiesResponse>
      <tev:TopicNamespaceLocation>http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation>
      <tev:FixedTopicSet>true</tev:FixedTopicSet>
      <tev:TopicExpressionDialect>http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet</tev:TopicExpressionDialect>
      <tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect>
    </tev:GetEventPropertiesResponse>`)
}

// CameraScopes returns ONVIF scope URIs advertised in WS-Discovery and GetScopes.
func CameraScopes(cam config.Camera, ep netmgr.CameraEndpoint) []string {
	safeName := strings.ReplaceAll(strings.TrimSpace(cam.Name), " ", "_")
	safeModel := strings.ReplaceAll(strings.TrimSpace(cam.Model), " ", "_")
	return []string{
		"onvif://www.onvif.org/type/video_encoder",
		"onvif://www.onvif.org/type/Network_Video_Transmitter",
		"onvif://www.onvif.org/Profile/Streaming",
		"onvif://www.onvif.org/hardware/" + safeModel,
		"onvif://www.onvif.org/name/" + safeName,
		"onvif://www.onvif.org/MAC/" + ep.VirtualMAC,
	}
}
