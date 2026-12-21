/*
 * © 2023 Snyk Limited All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package sbom

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func decodeCycloneDX1_4JSON(b []byte) (*cdx.BOM, error) {
	return decodeCycloneDX(b, cdx.BOMFileFormatJSON)
}

func decodeCycloneDX1_4XML(b []byte) (*cdx.BOM, error) {
	bom, err := decodeCycloneDX(b, cdx.BOMFileFormatXML)
	if err == nil && bom.XMLNS == "" {
		bom.XMLNS = cycloneDXXMLNamespace(b)
	}
	return bom, err
}

func cycloneDXXMLNamespace(b []byte) string {
	decoder := xml.NewDecoder(bytes.NewReader(b))
	for {
		token, err := decoder.Token()
		if err != nil {
			return ""
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		for _, attr := range start.Attr {
			isXMLNS := attr.Name.Local == "xmlns" || attr.Name.Space == "xmlns"
			if isXMLNS && strings.HasPrefix(attr.Value, "http://cyclonedx.org/schema/bom/") {
				return attr.Value
			}
		}
		return ""
	}
}

func decodeCycloneDX(b []byte, f cdx.BOMFileFormat) (*cdx.BOM, error) {
	bom := new(cdx.BOM)
	decoder := cdx.NewBOMDecoder(bytes.NewReader(b), f)
	if err := decoder.Decode(bom); err != nil {
		return nil, err
	}
	return bom, nil
}

func encodeCycloneDX1_4JSON(bom *cdx.BOM) encoderFn {
	return encodeCycloneDX(bom, cdx.BOMFileFormatJSON)
}

func encodeCycloneDX1_4XML(bom *cdx.BOM) encoderFn {
	return encodeCycloneDX(bom, cdx.BOMFileFormatXML)
}

func encodeCycloneDX(bom *cdx.BOM, f cdx.BOMFileFormat) encoderFn {
	return func(w io.Writer) error {
		return cdx.NewBOMEncoder(w, f).Encode(bom)
	}
}
